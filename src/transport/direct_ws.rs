use std::{
    collections::HashMap,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use mpc_mate::{
    coord::{MessageSendError, Relay},
    message::MESSAGE_HEADER_SIZE,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    sync::{Notify, mpsc},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, accept_async_with_config, connect_async_with_config,
    tungstenite::{Message as WsMessage, protocol::WebSocketConfig},
};

const DIRECT_WS_ROUTE_MAGIC: &[u8; 8] = b"DWSROUTE";
const DIRECT_WS_ROUTE_HEADER_LEN: usize = 8 + 8;

/// Number of live DirectWsRelay instances in this process.
///
/// Important: run direct-ws tests with `--test-threads=1`.
static DIRECT_WS_ROUTING_REFCOUNT: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
struct DirectWsRoutingGuard;

impl DirectWsRoutingGuard {
    fn new() -> Self {
        DIRECT_WS_ROUTING_REFCOUNT.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for DirectWsRoutingGuard {
    fn drop(&mut self) {
        DIRECT_WS_ROUTING_REFCOUNT.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn direct_ws_payload_routing_enabled() -> bool {
    DIRECT_WS_ROUTING_REFCOUNT.load(Ordering::SeqCst) > 0
}

/// Called by transport utils before sending encrypted unicast messages.
///
/// Central relay mode:
/// - no live `DirectWsRelay`, so this returns the original payload unchanged.
///
/// Direct-WS mode:
/// - live `DirectWsRelay` exists, so this adds a local-only routing wrapper.
/// - `DirectWsRelay::start_send` strips this wrapper before sending bytes
///   over the websocket.
pub fn maybe_wrap_direct_ws_payload(to_party: usize, payload: Vec<u8>) -> Vec<u8> {
    if !direct_ws_payload_routing_enabled() {
        return payload;
    }

    wrap_direct_ws_payload(to_party, payload)
}

pub fn wrap_direct_ws_payload(to_party: usize, payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(DIRECT_WS_ROUTE_HEADER_LEN + payload.len());

    out.extend_from_slice(DIRECT_WS_ROUTE_MAGIC);
    out.extend_from_slice(&(to_party as u64).to_be_bytes());
    out.extend_from_slice(&payload);

    out
}

fn try_unwrap_direct_ws_payload(
    mut item: Vec<u8>,
) -> Result<Option<(usize, Vec<u8>)>, MessageSendError> {
    if item.len() < DIRECT_WS_ROUTE_HEADER_LEN {
        return Ok(None);
    }

    if &item[..8] != DIRECT_WS_ROUTE_MAGIC {
        return Ok(None);
    }

    let mut party_bytes = [0u8; 8];
    party_bytes.copy_from_slice(&item[8..16]);

    let to_party_u64 = u64::from_be_bytes(party_bytes);
    let to_party: usize = to_party_u64.try_into().map_err(|_| MessageSendError)?;

    let payload = item.split_off(DIRECT_WS_ROUTE_HEADER_LEN);

    Ok(Some((to_party, payload)))
}

fn direct_ws_connect_timeout() -> Duration {
    let secs = std::env::var("DIRECT_WS_CONNECT_TIMEOUT_SECS")
        .ok()
        .and_then(|raw| raw.parse::<u64>().ok())
        .unwrap_or(30);

    Duration::from_secs(secs)
}

fn direct_ws_config() -> WebSocketConfig {
    let mut config = WebSocketConfig::default();
    config.max_message_size = None;
    config.max_frame_size = None;
    config
}

pub struct DirectWsRelay {
    party_id: usize,
    peers: Arc<Mutex<HashMap<usize, mpsc::UnboundedSender<Vec<u8>>>>>,
    incoming_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    _routing_guard: DirectWsRoutingGuard,
}

impl DirectWsRelay {
    pub async fn connect_party(
        party_id: usize,
        listen_addr: &str,
        peer_urls: Vec<(usize, String)>,
    ) -> Result<Self, MessageSendError> {
        let routing_guard = DirectWsRoutingGuard::new();

        let listener = TcpListener::bind(listen_addr)
            .await
            .map_err(|_| MessageSendError)?;

        let expected_peer_count = peer_urls.len();

        let peers = Arc::new(Mutex::new(HashMap::new()));
        let notify = Arc::new(Notify::new());

        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel::<Vec<u8>>();

        {
            let peers = peers.clone();
            let notify = notify.clone();
            let incoming_tx = incoming_tx.clone();

            tokio::spawn(async move {
                loop {
                    let Ok((tcp_stream, _addr)) = listener.accept().await else {
                        break;
                    };

                    let _ = tcp_stream.set_nodelay(true);

                    let peers = peers.clone();
                    let notify = notify.clone();
                    let incoming_tx = incoming_tx.clone();

                    tokio::spawn(async move {
                        let Ok(ws_stream) =
                            accept_async_with_config(tcp_stream, Some(direct_ws_config())).await
                        else {
                            return;
                        };

                        let _ =
                            register_socket(party_id, None, ws_stream, peers, incoming_tx, notify)
                                .await;
                    });
                }
            });
        }

        // Avoid duplicate sockets:
        // - party 0 listens only
        // - party 1 connects to party 0
        // - party 2 connects to party 0 and party 1
        for (peer_id, peer_url) in peer_urls
            .iter()
            .cloned()
            .filter(|(peer_id, _)| *peer_id < party_id)
        {
            let peers = peers.clone();
            let notify = notify.clone();
            let incoming_tx = incoming_tx.clone();

            tokio::spawn(async move {
                loop {
                    match connect_async_with_config(
                        peer_url.as_str(),
                        Some(direct_ws_config()),
                        false,
                    )
                    .await
                    {
                        Ok((ws_stream, _response)) => {
                            set_nodelay_if_plain_ws(&ws_stream);

                            let registered = register_socket(
                                party_id,
                                Some(peer_id),
                                ws_stream,
                                peers.clone(),
                                incoming_tx.clone(),
                                notify.clone(),
                            )
                            .await;

                            if registered.is_ok() {
                                return;
                            }

                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }

                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            });
        }

        let wait_for_peers = async {
            loop {
                let connected_peer_count = peers.lock().map_err(|_| MessageSendError)?.len();

                if connected_peer_count >= expected_peer_count {
                    return Ok::<(), MessageSendError>(());
                }

                notify.notified().await;
            }
        };

        tokio::time::timeout(direct_ws_connect_timeout(), wait_for_peers)
            .await
            .map_err(|_| MessageSendError)??;

        Ok(Self {
            party_id,
            peers,
            incoming_rx,
            _routing_guard: routing_guard,
        })
    }

    pub fn party_id(&self) -> usize {
        self.party_id
    }

    pub fn connected_peer_count(&self) -> usize {
        self.peers.lock().map(|p| p.len()).unwrap_or(0)
    }
}

fn set_nodelay_if_plain_ws(ws_stream: &WebSocketStream<MaybeTlsStream<TcpStream>>) {
    if let MaybeTlsStream::Plain(tcp_stream) = ws_stream.get_ref() {
        let _ = tcp_stream.set_nodelay(true);
    }
}

async fn register_socket<S>(
    local_party_id: usize,
    expected_peer_id: Option<usize>,
    mut ws_stream: WebSocketStream<S>,
    peers: Arc<Mutex<HashMap<usize, mpsc::UnboundedSender<Vec<u8>>>>>,
    incoming_tx: mpsc::UnboundedSender<Vec<u8>>,
    notify: Arc<Notify>,
) -> Result<(), MessageSendError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ws_stream
        .send(WsMessage::Binary(vec![local_party_id as u8].into()))
        .await
        .map_err(|_| MessageSendError)?;

    let remote_party_id = match ws_stream.next().await {
        Some(Ok(WsMessage::Binary(bytes))) if bytes.len() == 1 => bytes[0] as usize,
        _ => return Err(MessageSendError),
    };

    if let Some(expected) = expected_peer_id {
        if remote_party_id != expected {
            return Err(MessageSendError);
        }
    }

    let (mut writer, mut reader) = ws_stream.split();

    let (outgoing_tx, mut outgoing_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    {
        let mut peers_guard = peers.lock().map_err(|_| MessageSendError)?;

        if peers_guard.contains_key(&remote_party_id) {
            return Err(MessageSendError);
        }

        peers_guard.insert(remote_party_id, outgoing_tx);
    }

    println!(
        "[direct-ws party {}] registered peer {}",
        local_party_id, remote_party_id
    );

    notify.notify_waiters();

    {
        let peers = peers.clone();

        tokio::spawn(async move {
            while let Some(payload) = outgoing_rx.recv().await {
                if writer
                    .send(WsMessage::Binary(payload.into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }

            let _ = writer.close().await;
            remove_peer(&peers, remote_party_id);
        });
    }

    {
        let peers = peers.clone();

        tokio::spawn(async move {
            while let Some(item) = reader.next().await {
                match item {
                    Ok(WsMessage::Binary(bytes)) => {
                        if incoming_tx.send(bytes.to_vec()).is_err() {
                            break;
                        }
                    }

                    Ok(WsMessage::Close(_)) => {
                        break;
                    }

                    Ok(_) => {}

                    Err(_) => {
                        break;
                    }
                }
            }

            remove_peer(&peers, remote_party_id);
        });
    }

    Ok(())
}

fn remove_peer(peers: &Arc<Mutex<HashMap<usize, mpsc::UnboundedSender<Vec<u8>>>>>, peer_id: usize) {
    if let Ok(mut peers_guard) = peers.lock() {
        peers_guard.remove(&peer_id);
    }
}

impl Sink<Vec<u8>> for DirectWsRelay {
    type Error = MessageSendError;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: Vec<u8>) -> Result<(), Self::Error> {
        let this = self.get_mut();

        // Important:
        // Do NOT drop `item.len() == MESSAGE_HEADER_SIZE` here.
        //
        // In central-relay mode, header-sized frames are ASK frames.
        // In direct-WS mode, ASK frames should be skipped inside FilteredMsgRelay
        // before they reach this Sink.
        //
        // A real protocol message can also be header-sized, especially with
        // no-op test signatures and zero-sized payloads. Dropping those causes
        // hangs in coin / verify protocols.

        if let Some((to_party, payload)) = try_unwrap_direct_ws_payload(item.clone())? {
            let peer_tx = {
                let peers_guard = this.peers.lock().map_err(|_| MessageSendError)?;

                peers_guard
                    .get(&to_party)
                    .cloned()
                    .ok_or(MessageSendError)?
            };

            peer_tx.send(payload).map_err(|_| MessageSendError)?;
            return Ok(());
        }

        if item.len() < MESSAGE_HEADER_SIZE {
            return Err(MessageSendError);
        }

        // Broadcast path. Used by init/broadcast-style signed messages.
        let peer_txs = {
            let peers_guard = this.peers.lock().map_err(|_| MessageSendError)?;

            if peers_guard.is_empty() {
                return Err(MessageSendError);
            }

            peers_guard.values().cloned().collect::<Vec<_>>()
        };

        for peer_tx in peer_txs {
            peer_tx.send(item.clone()).map_err(|_| MessageSendError)?;
        }

        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();

        if let Ok(mut peers_guard) = this.peers.lock() {
            peers_guard.clear();
        }

        Poll::Ready(Ok(()))
    }
}

impl Stream for DirectWsRelay {
    type Item = Vec<u8>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        Pin::new(&mut this.incoming_rx).poll_recv(cx)
    }
}

impl Relay for DirectWsRelay {}
