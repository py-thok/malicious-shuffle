use std::ops::{MulAssign, Sub};

use elliptic_curve::{CurveArithmetic, Field};

// Compute minor of a matrix.
fn matrix_minor<C: CurveArithmetic>(
    matrix: &[Vec<C::Scalar>],
    i: usize,
    j: usize,
) -> Vec<Vec<C::Scalar>> {
    matrix
        .iter()
        .enumerate()
        .filter(|(idx, _)| *idx != i)
        .map(|(_, row)| {
            row.iter()
                .enumerate()
                .filter(|(idx, _)| *idx != j)
                .map(|(_, x)| *x)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>()
}

// Transpose a matrix
fn transpose<C: CurveArithmetic>(mut v: Vec<Vec<C::Scalar>>) -> Vec<Vec<C::Scalar>> {
    let len = v[0].len();

    for n in 0..len - 1 {
        for m in n + 1..len {
            let nm = &mut v[n][m] as *mut C::Scalar;
            let mn = &mut v[m][n] as *mut C::Scalar;

            // SAFETY: n != m, so nm and mn always points to separate locations
            unsafe { core::ptr::swap_nonoverlapping(nm, mn, 1) }
        }
    }

    v
}

// Get the matrix determinant
fn mod_bareiss_determinant<C: CurveArithmetic>(
    mut matrix: Vec<Vec<C::Scalar>>,
    rows: usize,
) -> Result<C::Scalar, &'static str> {
    if matrix.len() != rows || matrix[0].len() != rows {
        return Err("Not a square matrix");
    }

    let mut sign = C::Scalar::from(1_u64);

    for i in 0..(rows - 1) {
        // Swap rows if the diagonal element is zero
        if matrix[i][i].is_zero().into() {
            for m in (i + 1)..rows {
                if !bool::from(matrix[m][i].is_zero()) {
                    matrix.swap(i, m);
                    sign = -sign;
                    break;
                }
            }
        }

        // If the diagonal element is still zero then determinant is zero.
        // proof: https://math.stackexchange.com/questions/2799578/pivoting-in-the-bareiss-algorithm
        if matrix[i][i].is_zero().into() {
            return Ok(C::Scalar::ZERO);
        }

        for j in (i + 1)..rows {
            for k in (i + 1)..rows {
                let jki = matrix[j][k] * matrix[i][i];
                let jik = matrix[j][i] * matrix[i][k];
                matrix[j][k] = jki - jik;
                if i != 0 {
                    let inv = matrix[i - 1][i - 1].invert();
                    if inv.is_none().into() {
                        return Err("Modular inverse does not exist while computing determinant, Given ranks setup might not be valid");
                    }
                    matrix[j][k] *= inv.unwrap()
                }
            }
        }
    }

    Ok(matrix[rows - 1][rows - 1] * sign)
}

/// Calculates the modular inverse of a matrix, generic over curves
// TODO: Use result or option instead of panicking
pub fn matrix_inverse<C: CurveArithmetic>(
    matrix: Vec<Vec<C::Scalar>>,
    rows: usize,
) -> Vec<Vec<C::Scalar>> {
    let determinant =
        mod_bareiss_determinant::<C>(matrix.clone(), rows).expect("Error while finding det");
    let determinant_inv = determinant.invert().unwrap();
    let n = matrix.len();

    let minus_one = C::Scalar::ZERO.sub(&C::Scalar::ONE);
    if n == 2 {
        let a11 = matrix[1][1] * determinant_inv;
        let a12 = minus_one * matrix[0][1] * determinant_inv;
        let a21 = minus_one * matrix[1][0] * determinant_inv;
        let a22 = matrix[0][0] * determinant_inv;

        return vec![vec![a11, a12], vec![a21, a22]];
    }

    #[cfg(feature = "rayon")]
    let iter = matrix.par_iter();
    #[cfg(not(feature = "rayon"))]
    let iter = matrix.iter();

    let cofactors = iter.enumerate()
        .map(|(r, row)| {
            #[cfg(feature = "rayon")]
            let iter = row.par_iter();
            #[cfg(not(feature = "rayon"))]
            let iter = row.iter();

            iter.enumerate()
                .map(|(c, _)| {
                    let minor = matrix_minor::<C>(&matrix, r, c);
                    let minor_rows = minor.len();
                    let exponentiation = minus_one.pow([((r + c) as u64)]);
                    let value: C::Scalar = exponentiation
                        * mod_bareiss_determinant::<C>(minor, minor_rows)
                            .expect("Error while finding det for minor, Given ranks setup might not be valid");
                    value
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();

    let mut transposed = transpose::<C>(cofactors);

    for row in &mut transposed {
        for x in row {
            x.mul_assign(determinant_inv);
        }
    }

    transposed
}
