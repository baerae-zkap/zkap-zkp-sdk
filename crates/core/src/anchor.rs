//! Threshold anchor, host side: each slot's claims hash to a scalar `x`, and
//! the Vandermonde matrix maps `H(i, x_i)` to the `n - k + 1` anchor
//! evaluations. `derive_selector` finds which `k` slots a set of secrets fills.

use ark_crypto_primitives::crh::CRHScheme;
use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;
use ark_ff::{Field, One, Zero};
use thiserror::Error;

use crate::codec::{field_to_hex, hex_decimal_to_field, pad, try_str_to_fields};
use crate::poseidon::{params, PoseidonHash};
use crate::{
    AnchorSecret, ApplicationError, CircuitConfig, GenerateAnchorRequest, GenerateAnchorResponse,
    F, PAD_CHAR,
};

#[derive(Debug, Error)]
enum AnchorError {
    #[error("Dimension mismatch: {0}")]
    DimensionMismatch(String),
    #[error("Underlying cryptographic error: {0}")]
    CryptoError(String),
    #[error("Matrix error: {0}")]
    MatrixError(#[from] MatrixError),
    #[error("Verification failed")]
    VerificationFailed,
}

#[derive(Debug, Error)]
enum MatrixError {
    #[error("Length error: {0}")]
    LengthError(String),
    #[error("Singular matrix error")]
    SingularMatrix,
    #[error("No inverse")]
    NoInverse,
}

impl From<AnchorError> for ApplicationError {
    fn from(e: AnchorError) -> Self {
        ApplicationError::CryptographicError(e.to_string())
    }
}

/// Anchor evaluations for `n` secrets plus their chain hash `hanchor`.
pub fn generate_anchor(
    config: &CircuitConfig,
    request: GenerateAnchorRequest,
) -> Result<GenerateAnchorResponse, ApplicationError> {
    let expected = config.n as usize;
    let got = request.secrets.len();
    if got != expected {
        return Err(ApplicationError::AnchorDimensionMismatch { expected, got });
    }

    let matrix = VandermondeMatrix::new(config.n as usize, config.k as usize);
    let x_list: Vec<F> = request
        .secrets
        .iter()
        .map(|s| derive_x_from_secret(s, config))
        .collect::<Result<_, _>>()?;

    let anchor = anchor_from_secrets(params(), &x_list, &matrix)?;
    let hanchor = chain_hash(&anchor)?;

    Ok(GenerateAnchorResponse {
        anchor_evaluations: anchor.iter().map(|f| field_to_hex(*f)).collect(),
        hanchor: field_to_hex(hanchor),
    })
}

/// Slot selector (`1` = slot filled by a presented secret) for `k` secrets
/// against the anchor evaluations. Secrets must be in slot-ascending order;
/// permutations are not searched. Fails with
/// [`ApplicationError::NoValidSelector`] when no combination matches, and with
/// [`ApplicationError::AnchorEvaluationCount`] or
/// [`ApplicationError::SelectorSecretCount`] on a wrong length. An evaluation at or above the field modulus is rejected rather than reduced,
/// as the circuit rejects it.
pub fn derive_selector(
    config: &CircuitConfig,
    secrets: &[AnchorSecret],
    anchor_evaluations: &[String],
) -> Result<Vec<u8>, ApplicationError> {
    let expected = (config.n - config.k + 1) as usize;
    if anchor_evaluations.len() != expected {
        return Err(ApplicationError::AnchorEvaluationCount {
            expected,
            got: anchor_evaluations.len(),
        });
    }

    let matrix = VandermondeMatrix::new(config.n as usize, config.k as usize);
    let x_list: Vec<F> = secrets
        .iter()
        .map(|s| derive_x_from_secret(s, config))
        .collect::<Result<_, _>>()?;

    let anchor: Vec<F> = anchor_evaluations
        .iter()
        .enumerate()
        .map(|(i, s)| {
            hex_decimal_to_field(s).map_err(|e| {
                ApplicationError::InvalidFormat(format!(
                    "anchor_evaluations[{}]: invalid field-element string: {}",
                    i, e
                ))
            })
        })
        .collect::<Result<_, _>>()?;

    let params = params();
    let (_, n) = matrix.dimensions();
    let k = matrix.k;
    if x_list.len() != k {
        return Err(ApplicationError::SelectorSecretCount {
            expected: k,
            got: x_list.len(),
        });
    }

    for index_combo in generate_combinations(n, k) {
        let mut selector = vec![0u8; n];
        for &position in &index_combo {
            selector[position] = 1;
        }
        let witness = build_anchor_witness(params, &x_list, &selector, &matrix).map_err(|e| {
            ApplicationError::InvalidFormat(format!("Failed to build witness: {}", e))
        })?;
        if verify_anchor(&anchor, &witness).is_ok() {
            return Ok(selector);
        }
    }
    Err(ApplicationError::NoValidSelector)
}

/// `H(v[0])`, then `H(prev, v[i])`: the circuit's `hanchor` recipe.
fn chain_hash(values: &[F]) -> Result<F, ApplicationError> {
    if values.is_empty() {
        return Err(ApplicationError::HashFailed(
            "chain_hash on empty input".into(),
        ));
    }
    let mut h = PoseidonHash::evaluate(params(), [values[0]])
        .map_err(|e| ApplicationError::HashFailed(format!("Poseidon chain[0]: {}", e)))?;
    for v in &values[1..] {
        h = PoseidonHash::evaluate(params(), [h, *v])
            .map_err(|e| ApplicationError::HashFailed(format!("Poseidon chain[i]: {}", e)))?;
    }
    Ok(h)
}

/// Slot scalar `x`: Poseidon over `"aud"`, `"iss"`, `"sub"`, each quoted as
/// the JWT payload carries it and NUL-padded to its `max_*_len`, packed as
/// one byte string.
fn derive_x_from_secret(
    secret: &AnchorSecret,
    config: &CircuitConfig,
) -> Result<F, ApplicationError> {
    let claim = |which: &str, value: &str, max_len: u64| {
        pad(&format!("\"{}\"", value), max_len as usize, PAD_CHAR).map_err(|message| {
            ApplicationError::InvalidClaimValue {
                which: which.into(),
                message,
            }
        })
    };
    let input = [
        claim("audience", &secret.audience, config.max_aud_len)?,
        claim("issuer", &secret.issuer, config.max_iss_len)?,
        claim("subject", &secret.subject, config.max_sub_len)?,
    ]
    .concat();

    let limbs = try_str_to_fields(&input)
        .map_err(|e| ApplicationError::HashFailed(format!("byte-to-field conversion: {}", e)))?;
    PoseidonHash::evaluate(params(), limbs)
        .map_err(|e| ApplicationError::HashFailed(format!("Poseidon evaluation: {}", e)))
}

/// `Matrix · [H(i, x_i)]`.
fn anchor_from_secrets(
    params: &PoseidonConfig<F>,
    secrets: &[F],
    matrix: &VandermondeMatrix,
) -> Result<Vec<F>, AnchorError> {
    let (_, n) = matrix.dimensions();
    if secrets.len() != n {
        return Err(AnchorError::DimensionMismatch(format!(
            "Secrets length ({}) must match matrix n ({})",
            secrets.len(),
            n
        )));
    }
    let hashed: Vec<F> = secrets
        .iter()
        .enumerate()
        .map(|(i, &secret)| {
            PoseidonHash::evaluate(params, vec![F::from(i as u64), secret])
                .map_err(|_| AnchorError::CryptoError("Hash failed".to_string()))
        })
        .collect::<Result<_, _>>()?;
    Ok(matrix.multiply_vector(&hashed)?)
}

struct AnchorWitness {
    a: Vec<F>,
    b: Vec<F>,
    h_known: Vec<F>,
}

fn build_anchor_witness(
    params: &PoseidonConfig<F>,
    secrets: &[F],
    selector: &[u8],
    matrix: &VandermondeMatrix,
) -> Result<AnchorWitness, AnchorError> {
    let n = matrix.matrix[0].len();
    if selector.len() != n {
        return Err(AnchorError::DimensionMismatch(format!(
            "Selector length ({}) must match matrix n ({})",
            selector.len(),
            n
        )));
    }

    let a = matrix.calculate_vector_a(selector)?;
    let b = matrix.vector_multiply(&a)?;

    let mut h_known = vec![F::zero(); n];
    let mut hash_idx = 0;
    for (i, &sel) in selector.iter().enumerate() {
        if sel == 1 {
            if hash_idx >= secrets.len() {
                return Err(AnchorError::DimensionMismatch(format!(
                    "Not enough secrets provided. Expected at least {}, got {}",
                    hash_idx + 1,
                    secrets.len()
                )));
            }
            h_known[i] = PoseidonHash::evaluate(params, vec![F::from(i as u64), secrets[hash_idx]])
                .map_err(|_| AnchorError::CryptoError("Hash failed".to_string()))?;
            hash_idx += 1;
        }
    }

    Ok(AnchorWitness { a, b, h_known })
}

/// `⟨a, anchor⟩ == ⟨b, h_known⟩`.
fn verify_anchor(anchor: &[F], witness: &AnchorWitness) -> Result<(), AnchorError> {
    let lhs = inner_product(&witness.a, anchor)?;
    let rhs = inner_product(&witness.b, &witness.h_known)?;
    if lhs == rhs {
        Ok(())
    } else {
        Err(AnchorError::VerificationFailed)
    }
}

fn inner_product(v1: &[F], v2: &[F]) -> Result<F, AnchorError> {
    if v1.len() != v2.len() {
        return Err(AnchorError::DimensionMismatch(
            "Inner product vectors must have the same length".to_string(),
        ));
    }
    Ok(v1
        .iter()
        .zip(v2)
        .fold(F::zero(), |acc, (a, b)| acc + *a * *b))
}

/// Ascending `k`-subsets of `0..n` in lexicographic order.
fn generate_combinations(n: usize, k: usize) -> Vec<Vec<usize>> {
    if k > n {
        return vec![];
    }
    if k == 0 {
        return vec![vec![]];
    }
    if k == n {
        return vec![(0..n).collect()];
    }
    let mut result = Vec::new();
    let mut combination = vec![0; k];
    combinations_helper(0, 0, n, k, &mut combination, &mut result);
    result
}

fn combinations_helper(
    start: usize,
    depth: usize,
    n: usize,
    k: usize,
    combination: &mut Vec<usize>,
    result: &mut Vec<Vec<usize>>,
) {
    if depth == k {
        result.push(combination.clone());
        return;
    }
    for i in start..=(n - k + depth) {
        combination[depth] = i;
        combinations_helper(i + 1, depth + 1, n, k, combination, result);
    }
}

/// `m × n` Vandermonde matrix, `m = n - k + 1`, `matrix[i][j] = (i + 1)^j`.
struct VandermondeMatrix {
    matrix: Vec<Vec<F>>,
    n: usize,
    k: usize,
}

impl VandermondeMatrix {
    fn new(n: usize, k: usize) -> Self {
        if k > n {
            panic!("k must be less than or equal to n");
        }
        let m = n - k + 1;
        let matrix = (0..m)
            .map(|i| {
                let base = F::from((i + 1) as u64);
                (0..n).map(|j| base.pow([j as u64])).collect()
            })
            .collect();
        VandermondeMatrix { matrix, n, k }
    }

    fn dimensions(&self) -> (usize, usize) {
        let m = self.matrix.len();
        let n = if m > 0 { self.matrix[0].len() } else { 0 };
        (m, n)
    }

    /// Square submatrix of the given columns.
    fn create_submatrix(&self, column_indices: &[usize]) -> Result<Vec<Vec<F>>, MatrixError> {
        let m = self.matrix.len();
        if column_indices.len() != m {
            return Err(MatrixError::LengthError(format!(
                "Column indices length ({}) must match matrix row count ({})",
                column_indices.len(),
                m
            )));
        }
        for &idx in column_indices {
            if idx >= self.n {
                return Err(MatrixError::LengthError(format!(
                    "Column index {} out of bounds (max: {})",
                    idx,
                    self.n - 1
                )));
            }
        }
        Ok(self
            .matrix
            .iter()
            .map(|row| column_indices.iter().map(|&c| row[c]).collect())
            .collect())
    }

    /// `a` with `a · Sub = e_m`, where `Sub` takes the unknown columns plus
    /// the first known one and `e_m` is the last unit vector.
    fn calculate_vector_a(&self, selector: &[u8]) -> Result<Vec<F>, MatrixError> {
        let (m, n) = self.dimensions();
        if selector.len() != n {
            return Err(MatrixError::LengthError(format!(
                "Selector length ({}) must match n ({})",
                selector.len(),
                n
            )));
        }

        let (mut submatrix_cols, known): (Vec<usize>, Vec<usize>) =
            (0..n).partition(|&i| selector[i] == 0);
        if known.len() != self.k {
            return Err(MatrixError::LengthError(format!(
                "Number of known indices ({}) must match k ({})",
                known.len(),
                self.k
            )));
        }
        submatrix_cols.push(known[0]);

        let submatrix = self.create_submatrix(&submatrix_cols)?;
        let mut target = vec![F::zero(); m];
        target[m - 1] = F::one();
        solve_linear_system(&submatrix, &target)
    }

    /// `Matrix · v`.
    fn multiply_vector(&self, vector: &[F]) -> Result<Vec<F>, MatrixError> {
        let (_, n) = self.dimensions();
        if vector.len() != n {
            return Err(MatrixError::LengthError(format!(
                "Vector length ({}) must match matrix n ({})",
                vector.len(),
                n
            )));
        }
        Ok(self
            .matrix
            .iter()
            .map(|row| {
                row.iter()
                    .zip(vector)
                    .fold(F::zero(), |acc, (m, v)| acc + *m * *v)
            })
            .collect())
    }

    /// `v · Matrix`.
    fn vector_multiply(&self, vector: &[F]) -> Result<Vec<F>, MatrixError> {
        let m = self.matrix.len();
        if vector.len() != m {
            return Err(MatrixError::LengthError(format!(
                "Vector length ({}) must match matrix m ({})",
                vector.len(),
                m
            )));
        }
        let mut result = vec![F::zero(); self.n];
        for (col, res) in result.iter_mut().enumerate() {
            for (row, v) in vector.iter().enumerate() {
                *res += *v * self.matrix[row][col];
            }
        }
        Ok(result)
    }
}

/// Solve `Mᵀ · x = target` by Gaussian elimination with partial pivoting.
fn solve_linear_system(matrix: &[Vec<F>], target: &[F]) -> Result<Vec<F>, MatrixError> {
    let size = target.len();
    if matrix.len() != size || matrix[0].len() != size {
        return Err(MatrixError::LengthError(
            "Matrix must be square for linear system solving".to_string(),
        ));
    }

    let mut m_t: Vec<Vec<F>> = (0..size)
        .map(|r| (0..size).map(|c| matrix[c][r]).collect())
        .collect();
    let mut rhs = target.to_vec();

    for i in 0..size {
        let mut pivot = i;
        while pivot < size && m_t[pivot][i].is_zero() {
            pivot += 1;
        }
        if pivot == size {
            return Err(MatrixError::SingularMatrix);
        }
        if pivot != i {
            m_t.swap(i, pivot);
            rhs.swap(i, pivot);
        }

        let inv = m_t[i][i].inverse().ok_or(MatrixError::NoInverse)?;
        for j in (i + 1)..size {
            let factor = m_t[j][i] * inv;
            let row_i = m_t[i].clone();
            let rhs_i = rhs[i];
            for k in i..size {
                m_t[j][k] -= row_i[k] * factor;
            }
            rhs[j] -= rhs_i * factor;
        }
    }

    let mut solution = vec![F::zero(); size];
    for i in (0..size).rev() {
        let mut sum = F::zero();
        for j in (i + 1)..size {
            sum += m_t[i][j] * solution[j];
        }
        let inv = m_t[i][i].inverse().ok_or(MatrixError::NoInverse)?;
        solution[i] = (rhs[i] - sum) * inv;
    }
    Ok(solution)
}
