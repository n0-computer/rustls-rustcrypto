use rustls::NamedGroup;
use rustls_rustcrypto::provider as rustcrypto_provider;

fn group(name: NamedGroup) -> &'static dyn rustls::crypto::SupportedKxGroup {
    let provider = rustcrypto_provider();
    *provider
        .kx_groups
        .iter()
        .find(|g| g.name() == name)
        .unwrap()
}

#[test]
fn x25519_rejects_all_zero_output() {
    let x25519 = group(NamedGroup::X25519);
    // The identity point gives an all-zero shared secret.
    assert!(x25519.start_and_complete(&[0; 32]).is_err());
    assert!(x25519.start().unwrap().complete(&[0; 32]).is_err());
}

#[cfg(feature = "ml-kem")]
mod x25519mlkem768 {
    use super::*;
    use rustls_rustcrypto::X25519MLKEM768;

    const ENCAP_LEN: usize = 1184;
    const CIPHERTEXT_LEN: usize = 1088;

    #[test]
    fn is_preferred() {
        let groups: Vec<NamedGroup> = rustcrypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            groups[..2],
            [NamedGroup::X25519MLKEM768, NamedGroup::X25519]
        );
    }

    #[test]
    fn is_tls13_only() {
        assert!(X25519MLKEM768.usable_for_version(rustls::ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(rustls::ProtocolVersion::TLSv1_2));
    }

    #[test]
    fn round_trip() {
        let client = X25519MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), ENCAP_LEN + 32);

        let server = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), CIPHERTEXT_LEN + 32);

        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    // A round trip cannot see the order of the two secrets, so pin it against plain X25519.
    #[test]
    fn secret_is_mlkem_then_x25519() {
        let client = X25519MLKEM768.start().unwrap();
        let (_, classical_share) = client.hybrid_component().unwrap();
        assert_eq!(classical_share, &client.pub_key()[ENCAP_LEN..]);

        let hybrid = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        let classical = group(NamedGroup::X25519)
            .start_and_complete(classical_share)
            .unwrap();
        let server_share = [&hybrid.pub_key[..CIPHERTEXT_LEN], &classical.pub_key].concat();

        let client_secret = client.complete(&server_share).unwrap();
        let expected = [
            &hybrid.secret.secret_bytes()[..32],
            classical.secret.secret_bytes(),
        ]
        .concat();
        assert_eq!(client_secret.secret_bytes(), expected);
    }

    #[test]
    fn hybrid_component_completes_with_plain_x25519() {
        let client = X25519MLKEM768.start().unwrap();
        let (group_name, classical_share) = client.hybrid_component().unwrap();
        assert_eq!(group_name, NamedGroup::X25519);
        let server = group(NamedGroup::X25519)
            .start_and_complete(classical_share)
            .unwrap();
        let client_secret = client.complete_hybrid_component(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn rejects_bad_shares() {
        let client = X25519MLKEM768.start().unwrap();
        let share = client.pub_key();
        let too_long = [share, &[0]].concat();
        let zero_x25519 = [&share[..ENCAP_LEN], &[0; 32]].concat();
        // Coefficients above q fail the FIPS 203 modulus check.
        let bad_mlkem = [&[0xff; 1152][..], &share[1152..]].concat();
        for bad in [
            &share[..share.len() - 1],
            &too_long,
            &zero_x25519,
            &bad_mlkem,
        ] {
            assert!(X25519MLKEM768.start_and_complete(bad).is_err());
        }

        let server = X25519MLKEM768.start_and_complete(share).unwrap();
        let zero_x25519 = [&server.pub_key[..CIPHERTEXT_LEN], &[0; 32]].concat();
        assert!(client.complete(&zero_x25519).is_err());
    }
}
