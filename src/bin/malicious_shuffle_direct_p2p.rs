use malicious_shuffle::{
    field::GFp,
    modarith::types::ModArithmeticShare,
    profiler::{self, ProfilerHandle},
    shuffle::malicious_shuffle::run_malicious_shuffle,
    transport::{
        direct_ws::DirectWsRelay,
        proto::FilteredMsgRelay,
        setup::{
            common::SetupMessage,
            NoSigningKey, NoVerifyingKey,
        },
        types::ProtocolError,
        utils::TagOffsetCounter,
    },
};
use merlin::Transcript;
use sha2::{Digest, Sha256};
use mpc_mate::message::InstanceId;
use std::{env, fs, path::PathBuf, time::Instant};

fn parse_party_id() -> usize {
    let raw = env::var("PARTY_ID").expect("set PARTY_ID=0|1|2");
    let party = raw
        .parse::<usize>()
        .unwrap_or_else(|_| panic!("PARTY_ID must be 0|1|2, got '{raw}'"));
    assert!(party < 3, "PARTY_ID must be 0|1|2, got {party}");
    party
}

fn parse_n(default_n: usize) -> usize {
    let raw = env::var("MALICIOUS_SHUFFLE_N")
        .or_else(|_| env::var("SHUFFLE_N"))
        .unwrap_or_else(|_| default_n.to_string());
    let n = raw
        .parse::<usize>()
        .unwrap_or_else(|_| panic!("MALICIOUS_SHUFFLE_N/SHUFFLE_N must be a usize, got '{raw}'"));
    assert!(n > 0, "shuffle input size must be non-zero");
    n
}

fn parse_instance() -> [u8; 32] {
    // For multi-host runs this must be identical on all servers.
    // We accept either:
    // - INSTANCE_HEX: 64 hex chars
    // - INSTANCE: any string (we SHA256 it into 32 bytes)
    if let Ok(hex) = env::var("INSTANCE_HEX") {
        let hex = hex.trim();
        let bytes = hex::decode(hex).unwrap_or_else(|_| {
            panic!("INSTANCE_HEX must be 64 hex chars (32 bytes), got '{hex}'")
        });
        assert!(
            bytes.len() == 32,
            "INSTANCE_HEX must decode to 32 bytes, got {} bytes",
            bytes.len()
        );
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return out;
    }

    let raw = env::var("INSTANCE")
        .expect("set INSTANCE_HEX=<64-hex> (recommended) or INSTANCE=<string> on all 3 servers");
    Sha256::new().chain_update(raw.as_bytes()).finalize().into()
}

fn seed_for_party(instance: [u8; 32], party_id: usize) -> [u8; 32] {
    let mixin = [party_id as u8 + 1];
    Sha256::new()
        .chain_update(instance)
        .chain_update(b"party-seed")
        .chain_update(mixin)
        .finalize()
        .into()
}

fn build_setup(instance: [u8; 32], party_id: usize) -> SetupMessage<NoSigningKey, NoVerifyingKey> {
    let party_vk: Vec<NoVerifyingKey> = (0..3).map(NoVerifyingKey::new).collect();
    SetupMessage::new(InstanceId::new(instance), NoSigningKey, party_id, party_vk)
        .with_ttl(std::time::Duration::from_secs(1000))
}

fn build_constant_input_shares(n: usize, party_id: usize, value: GFp) -> Vec<ModArithmeticShare> {
    vec![ModArithmeticShare::from_constant(&value, party_id); n]
}

fn peer_endpoints(party: usize) -> (String, Vec<(usize, String)>) {
    let listen_addr = env::var(format!("DIRECT_WS_P{party}_LISTEN_ADDR"))
        .or_else(|_| env::var("DIRECT_WS_LISTEN_ADDR"))
        .unwrap_or_else(|_| {
            panic!("set DIRECT_WS_LISTEN_ADDR or DIRECT_WS_P{party}_LISTEN_ADDR")
        });

    let mut peers = Vec::with_capacity(2);
    for peer_party in 0..3 {
        if peer_party == party {
            continue;
        }
        let ws_url = env::var(format!("DIRECT_WS_P{peer_party}_WS_URL"))
            .or_else(|_| env::var(format!("DIRECT_WS_P{peer_party}_URL")))
            .unwrap_or_else(|_| {
                panic!("set DIRECT_WS_P{peer_party}_WS_URL (or DIRECT_WS_P{peer_party}_URL)")
            });
        peers.push((peer_party, ws_url));
    }

    (listen_addr, peers)
}

fn prepare_profiler_output_paths(run_label: &str, party: usize) -> (PathBuf, PathBuf, PathBuf) {
    let out_dir = env::var("SHUFFLE_PROFILER_OUTPUT_DIR")
        .unwrap_or_else(|_| "target/shuffle-profiler".to_string());
    let out_dir = PathBuf::from(out_dir);
    fs::create_dir_all(&out_dir).expect("failed to create profiler output directory");

    let flat = out_dir.join(format!("{run_label}_party_{party}_flat.txt"));
    let tree = out_dir.join(format!("{run_label}_party_{party}_tree.txt"));
    let summary = out_dir.join(format!("{run_label}_party_{party}_summary.txt"));
    (flat, tree, summary)
}

async fn run_party() -> Result<(), ProtocolError> {
    let party = parse_party_id();
    let n = parse_n(100_000);
    let instance = parse_instance();
    let setup = build_setup(instance, party);
    let seed = seed_for_party(instance, party);

    let (listen_addr, peer_urls) = peer_endpoints(party);

    let connect_timeout_secs: u64 = env::var("DIRECT_WS_CONNECT_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
    let party_timeout_secs: u64 = env::var("MALICIOUS_SHUFFLE_PARTY_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);

    eprintln!(
        "[party {party}] n={n} listen_addr={listen_addr} peers={:?} instance={}",
        peer_urls,
        hex::encode(instance)
    );

    let relay = tokio::time::timeout(
        std::time::Duration::from_secs(connect_timeout_secs),
        DirectWsRelay::connect_party(party, &listen_addr, peer_urls),
    )
    .await
    .unwrap_or_else(|_| {
        eprintln!(
            "[party {party}] failed to connect peers within {connect_timeout_secs}s"
        );
        std::process::exit(1);
    })?;

    let mut relay = FilteredMsgRelay::new(relay);

    // Derive init/common-rand seeds exactly like the test harness.
    let mut init_seed = [0u8; 32];
    let mut common_randomness_seed = [0u8; 32];
    let mut transcript = Transcript::new(b"bench");
    transcript.append_message(b"seed", &seed);
    transcript.challenge_bytes(b"init-seed", &mut init_seed);
    transcript.challenge_bytes(b"common-randomness-seed", &mut common_randomness_seed);

    let shares = build_constant_input_shares(n, party, GFp::from(1u32));
    let mut tag_offset_counter = TagOffsetCounter::new();

    let profiler_handle = ProfilerHandle::new(party);
    let start = Instant::now();

    let fut = profiler::profile_async(profiler_handle.clone(), async move {
        let (_sid, mut mpc_encryption) =
            malicious_shuffle::transport::init::run_init(&setup, init_seed, &mut relay).await?;

        let mut common_randomness = malicious_shuffle::common_randomness::run_common_randomness(
            &setup,
            common_randomness_seed,
            &mut mpc_encryption,
            &mut relay,
        )
        .await?;

        let _out = run_malicious_shuffle(
            &setup,
            &mut mpc_encryption,
            &mut tag_offset_counter,
            &mut relay,
            &shares,
            &mut common_randomness,
        )
        .await?;

        Ok::<(), ProtocolError>(())
    });

    tokio::time::timeout(std::time::Duration::from_secs(party_timeout_secs), fut)
        .await
        .unwrap_or_else(|_| {
            eprintln!(
                "[party {party}] protocol did not finish within {party_timeout_secs}s"
            );
            std::process::exit(1);
        })?;

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    let run_label = env::var("RUN_LABEL").unwrap_or_else(|_| {
        format!(
            "malicious_shuffle_direct_p2p_n_{}_instance_{}",
            n,
            hex::encode(instance)
        )
    });
    let (flat, tree, summary) = prepare_profiler_output_paths(&run_label, party);
    fs::write(&flat, profiler_handle.format_flat_sequence()).expect("write flat profiler");
    fs::write(&tree, profiler_handle.format_call_tree()).expect("write tree profiler");
    fs::write(&summary, profiler_handle.format_summary()).expect("write summary profiler");

    println!(
        "[party {party}] OK elapsed_ms={elapsed_ms:.3} profiler_flat={} profiler_tree={} profiler_summary={}",
        flat.display(),
        tree.display(),
        summary.display()
    );

    Ok(())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    if let Err(err) = run_party().await {
        eprintln!("party failed: {err}");
        std::process::exit(1);
    }
}

