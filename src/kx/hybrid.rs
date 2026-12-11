//! The [X25519MLKEM768] hybrid key exchange.
//!
//! Follows rustls' `aws_lc_rs::pq` module, specialised to this one group.
//!
//! [X25519MLKEM768]: <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>

use alloc::boxed::Box;
use alloc::vec::Vec;

use crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use getrandom::rand_core::UnwrapErr;
use ml_kem::kem::{Decapsulate, Encapsulate, Generate, KeyExport, TryKeyInit};
use ml_kem::ml_kem_768;
use rustls::{crypto, Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

use super::X25519;

/// The X25519MLKEM768 key exchange group. TLS 1.3 only.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

const X25519_LEN: usize = 32;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const MLKEM768_ENCAP_LEN: usize = 1184;

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let decaps_key =
            ml_kem_768::DecapsulationKey::generate_from_rng(&mut UnwrapErr(getrandom::SysRng));
        let classical = X25519.start()?;
        let combined_pub_key = [
            decaps_key.encapsulation_key().to_bytes().as_slice(),
            classical.pub_key(),
        ]
        .concat();

        Ok(Box::new(ActiveX25519MlKem768 {
            decaps_key,
            classical,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (post_quantum_share, classical_share) =
            split(client_share, MLKEM768_ENCAP_LEN).ok_or(INVALID_KEY_SHARE)?;

        let encaps_key = ml_kem_768::EncapsulationKey::new_from_slice(post_quantum_share)
            .map_err(|_| INVALID_KEY_SHARE)?;
        let (ciphertext, post_quantum_secret) =
            encaps_key.encapsulate_with_rng(&mut UnwrapErr(getrandom::SysRng));
        let classical = X25519.start_and_complete(classical_share)?;

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [ciphertext.as_slice(), &classical.pub_key].concat(),
            secret: concat_secrets(&post_quantum_secret, &classical.secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    decaps_key: ml_kem_768::DecapsulationKey,
    classical: Box<dyn ActiveKeyExchange>,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let (post_quantum_share, classical_share) =
            split(peer_pub_key, MLKEM768_CIPHERTEXT_LEN).ok_or(INVALID_KEY_SHARE)?;

        let post_quantum_secret = self
            .decaps_key
            .decapsulate_slice(post_quantum_share)
            .map_err(|_| INVALID_KEY_SHARE)?;
        let classical_secret = self.classical.complete(classical_share)?;

        Ok(concat_secrets(&post_quantum_secret, &classical_secret))
    }

    /// Allow the classical computation to be offered and selected separately.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Return the ML-KEM and X25519 components of a key share.
fn split(share: &[u8], post_quantum_share_len: usize) -> Option<(&[u8], &[u8])> {
    if share.len() != post_quantum_share_len + X25519_LEN {
        return None;
    }
    Some(share.split_at(post_quantum_share_len))
}

fn concat_secrets(post_quantum: &[u8], classical: &SharedSecret) -> SharedSecret {
    SharedSecret::from([post_quantum, classical.secret_bytes()].concat())
}
