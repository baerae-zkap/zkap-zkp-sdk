use zkap_zkp_core::{generate_poseidon_hash, ApplicationError, HashRequest};

#[test]
fn generate_poseidon_hash_rejects_an_empty_list() {
    let r = generate_poseidon_hash(HashRequest {
        field_elements: vec![],
    });
    assert!(matches!(r, Err(ApplicationError::InvalidFormat(_))), "{r:?}");
}
