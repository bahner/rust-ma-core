use ml_dsa::{
    Generate as _, Keypair as _, MlDsa65, Signer as _, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{
    kem::{Decapsulate as _, Encapsulate as _, Kem as _},
    DecapsulationKey as MlKemDecapsulationKey, EncapsulationKey as MlKemEncapsulationKey,
    KeyExport as _, MlKem768, TryKeyInit as _,
};

use crate::{
    did::Did,
    error::{MaError, MaResult as Result},
    multiformat::{public_key_multibase_decode, public_key_multibase_encode},
};

pub const ASSERTION_METHOD_KEY_TYPE: &str = "Multikey";
pub const KEY_AGREEMENT_KEY_TYPE: &str = "Multikey";

// https://github.com/multiformats/multicodec/blob/master/table.csv
pub const CODEC_ML_DSA_65_PUB: u64 = 0x1211;
pub const CODEC_ML_KEM_768_PUB: u64 = 0x120c;

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
pub const ML_DSA_65_SEED_LEN: usize = 32;
pub const ML_KEM_768_PUBLIC_KEY_LEN: usize = 1184;
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;
pub const ML_KEM_768_SEED_LEN: usize = 64;

/// ML-DSA-65 signing key for document proofs and message signatures.
///
/// # Examples
///
/// ```
/// use ma_core::{Did, SigningKey};
///
/// let did = Did::new_url("k51qzi5uqu5dj9807pbuod1pplf0vxh8m4lfy3ewl9qbm2s8dsf9ugdf9gedhr", None::<String>).unwrap();
/// let key = SigningKey::generate(did).unwrap();
///
/// let signature = key.sign(b"hello world");
/// assert_eq!(signature.len(), ma_core::ML_DSA_65_SIGNATURE_LEN);
///
/// // Export and reimport the ML-DSA-65 seed.
/// let bytes = key.private_key_bytes();
/// let did2 = Did::new_url("k51qzi5uqu5dj9807pbuod1pplf0vxh8m4lfy3ewl9qbm2s8dsf9ugdf9gedhr", None::<String>).unwrap();
/// let restored = SigningKey::from_private_key_bytes(did2, bytes).unwrap();
/// assert_eq!(key.public_key_multibase, restored.public_key_multibase);
/// ```
#[derive(Clone)]
pub struct SigningKey {
    pub did: Did,
    pub key_type: String,
    secret_key: MlDsaSigningKey<MlDsa65>,
    pub public_key_multibase: String,
}

impl SigningKey {
    pub fn generate(did: Did) -> Result<Self> {
        let signing_key = MlDsaSigningKey::<MlDsa65>::generate();
        let public_key_multibase = public_key_multibase_encode(
            CODEC_ML_DSA_65_PUB,
            signing_key.verifying_key().encode().as_slice(),
        );

        Ok(Self {
            did,
            key_type: ASSERTION_METHOD_KEY_TYPE.to_string(),
            secret_key: signing_key,
            public_key_multibase,
        })
    }

    #[must_use]
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        self.secret_key.sign(data).encode().as_slice().to_vec()
    }

    #[must_use]
    pub fn verifying_key(&self) -> MlDsaVerifyingKey<MlDsa65> {
        self.secret_key.verifying_key()
    }

    #[must_use]
    pub fn private_key_bytes(&self) -> [u8; ML_DSA_65_SEED_LEN] {
        let seed = self.secret_key.to_seed();
        let mut bytes = [0u8; ML_DSA_65_SEED_LEN];
        bytes.copy_from_slice(seed.as_slice());
        bytes
    }

    pub fn from_private_key_bytes(did: Did, private_key: [u8; ML_DSA_65_SEED_LEN]) -> Result<Self> {
        let seed: ml_dsa::Seed = private_key.into();
        let signing_key = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
        let public_key_multibase = public_key_multibase_encode(
            CODEC_ML_DSA_65_PUB,
            signing_key.verifying_key().encode().as_slice(),
        );

        Ok(Self {
            did,
            key_type: ASSERTION_METHOD_KEY_TYPE.to_string(),
            secret_key: signing_key,
            public_key_multibase,
        })
    }

    pub fn validate(&self) -> Result<()> {
        Did::validate(&self.did.id())?;

        if self.key_type != ASSERTION_METHOD_KEY_TYPE {
            return Err(MaError::InvalidKeyType);
        }

        let (codec, key_bytes) = public_key_multibase_decode(&self.public_key_multibase)?;
        if codec != CODEC_ML_DSA_65_PUB {
            return Err(MaError::InvalidMulticodec {
                expected: CODEC_ML_DSA_65_PUB,
                actual: codec,
            });
        }

        if key_bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(MaError::InvalidKeyLength {
                expected: ML_DSA_65_PUBLIC_KEY_LEN,
                actual: key_bytes.len(),
            });
        }

        Ok(())
    }
}

/// ML-KEM-768 encryption key for envelope key encapsulation.
///
/// Used to encapsulate and decapsulate the shared secret that protects an
/// [`Envelope`](crate::Envelope).
///
/// # Examples
///
/// ```
/// use ma_core::{Did, EncryptionKey};
///
/// let did = Did::new_url("k51qzi5uqu5dj9807pbuod1pplf0vxh8m4lfy3ewl9qbm2s8dsf9ugdf9gedhr", None::<String>).unwrap();
/// let key = EncryptionKey::generate(did).unwrap();
///
/// // Export and reimport the ML-KEM-768 seed.
/// let bytes = key.private_key_bytes();
/// let did2 = Did::new_url("k51qzi5uqu5dj9807pbuod1pplf0vxh8m4lfy3ewl9qbm2s8dsf9ugdf9gedhr", None::<String>).unwrap();
/// let restored = EncryptionKey::from_private_key_bytes(did2, bytes).unwrap();
/// assert_eq!(key.public_key_multibase, restored.public_key_multibase);
/// ```
#[derive(Clone)]
pub struct EncryptionKey {
    pub did: Did,
    pub key_type: String,
    private_key: MlKemDecapsulationKey<MlKem768>,
    pub public_key_multibase: String,
}

impl EncryptionKey {
    pub fn generate(did: Did) -> Result<Self> {
        let (private_key, public_key) = MlKem768::generate_keypair();
        let public_key_multibase =
            public_key_multibase_encode(CODEC_ML_KEM_768_PUB, public_key.to_bytes().as_slice());

        Ok(Self {
            did,
            key_type: KEY_AGREEMENT_KEY_TYPE.to_string(),
            private_key,
            public_key_multibase,
        })
    }

    #[must_use]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.private_key
            .encapsulation_key()
            .to_bytes()
            .as_slice()
            .to_vec()
    }

    pub fn encapsulate(&self) -> Result<(Vec<u8>, [u8; 32])> {
        Self::encapsulate_to(&self.public_key_bytes())
    }

    pub fn encapsulate_to(public_key_bytes: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
        if public_key_bytes.len() != ML_KEM_768_PUBLIC_KEY_LEN {
            return Err(MaError::InvalidKeyLength {
                expected: ML_KEM_768_PUBLIC_KEY_LEN,
                actual: public_key_bytes.len(),
            });
        }

        let public_key = MlKemEncapsulationKey::<MlKem768>::new_from_slice(public_key_bytes)
            .map_err(|_| MaError::Crypto)?;
        let (ciphertext, shared_key) = public_key.encapsulate();

        let mut shared_secret = [0u8; 32];
        shared_secret.copy_from_slice(shared_key.as_slice());
        Ok((ciphertext.as_slice().to_vec(), shared_secret))
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32]> {
        if ciphertext.len() != ML_KEM_768_CIPHERTEXT_LEN {
            return Err(MaError::InvalidKemCiphertextLength);
        }

        let shared_key = self
            .private_key
            .decapsulate_slice(ciphertext)
            .map_err(|_| MaError::InvalidKemCiphertextLength)?;

        let mut shared_secret = [0u8; 32];
        shared_secret.copy_from_slice(shared_key.as_slice());
        Ok(shared_secret)
    }

    #[must_use]
    pub fn private_key_bytes(&self) -> [u8; ML_KEM_768_SEED_LEN] {
        let seed = self.private_key.to_bytes();
        let mut bytes = [0u8; ML_KEM_768_SEED_LEN];
        bytes.copy_from_slice(seed.as_slice());
        bytes
    }

    pub fn from_private_key_bytes(
        did: Did,
        private_key: [u8; ML_KEM_768_SEED_LEN],
    ) -> Result<Self> {
        let seed: ml_kem::Seed = private_key.into();
        let private_key = MlKemDecapsulationKey::<MlKem768>::from_seed(seed);
        let public_key = private_key.encapsulation_key().to_bytes();
        let public_key_multibase =
            public_key_multibase_encode(CODEC_ML_KEM_768_PUB, public_key.as_slice());

        Ok(Self {
            did,
            key_type: KEY_AGREEMENT_KEY_TYPE.to_string(),
            private_key,
            public_key_multibase,
        })
    }

    pub fn validate(&self) -> Result<()> {
        Did::validate(&self.did.id())?;

        if self.key_type != KEY_AGREEMENT_KEY_TYPE {
            return Err(MaError::InvalidKeyType);
        }

        let (codec, key_bytes) = public_key_multibase_decode(&self.public_key_multibase)?;
        if codec != CODEC_ML_KEM_768_PUB {
            return Err(MaError::InvalidMulticodec {
                expected: CODEC_ML_KEM_768_PUB,
                actual: codec,
            });
        }

        if key_bytes.len() != ML_KEM_768_PUBLIC_KEY_LEN {
            return Err(MaError::InvalidKeyLength {
                expected: ML_KEM_768_PUBLIC_KEY_LEN,
                actual: key_bytes.len(),
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Signature as MlDsaSignature, Verifier as _};

    fn test_did() -> Did {
        Did::new_url(
            "k51qzi5uqu5dj9807pbuod1pplf0vxh8m4lfy3ewl9qbm2s8dsf9ugdf9gedhr",
            None::<String>,
        )
        .expect("valid did")
    }

    fn test_did2() -> Did {
        Did::new_url(
            "k51qzi5uqu5dkkciu33khkzbcmxtyhn376i1e83tya8kuy7z9euedzyr5nhoew",
            None::<String>,
        )
        .expect("valid did 2")
    }

    fn verify(key: &SigningKey, data: &[u8], signature_bytes: &[u8]) {
        let signature =
            MlDsaSignature::<MlDsa65>::try_from(signature_bytes).expect("valid signature bytes");
        key.verifying_key()
            .verify(data, &signature)
            .expect("signature should verify");
    }

    // ── SigningKey ───────────────────────────────────────────────────────────

    #[test]
    fn signing_key_sign_and_verify() {
        let sk = SigningKey::generate(test_did()).unwrap();
        let data = b"sign me please";
        let signature = sk.sign(data);
        assert_eq!(signature.len(), ML_DSA_65_SIGNATURE_LEN);
        verify(&sk, data, &signature);
    }

    #[test]
    fn signing_key_different_data_does_not_verify() {
        let sk = SigningKey::generate(test_did()).unwrap();
        let signature_bytes = sk.sign(b"original");
        let signature = MlDsaSignature::<MlDsa65>::try_from(signature_bytes.as_slice()).unwrap();
        assert!(
            sk.verifying_key().verify(b"tampered", &signature).is_err(),
            "signature over different data must not verify"
        );
    }

    #[test]
    fn signing_key_from_private_key_bytes_round_trip() {
        let sk = SigningKey::generate(test_did()).unwrap();
        let bytes = sk.private_key_bytes();
        let restored = SigningKey::from_private_key_bytes(test_did(), bytes).unwrap();
        assert_eq!(sk.public_key_multibase, restored.public_key_multibase);
    }

    #[test]
    fn signing_key_restored_key_verifies_original_signature() {
        let sk = SigningKey::generate(test_did()).unwrap();
        let data = b"persist me";
        let signature = sk.sign(data);
        let restored =
            SigningKey::from_private_key_bytes(test_did(), sk.private_key_bytes()).unwrap();
        verify(&restored, data, &signature);
    }

    #[test]
    fn signing_key_validate_passes_for_valid_key() {
        let sk = SigningKey::generate(test_did()).unwrap();
        sk.validate().unwrap();
    }

    // ── EncryptionKey ────────────────────────────────────────────────────────

    #[test]
    fn encryption_key_from_private_key_bytes_round_trip() {
        let ek = EncryptionKey::generate(test_did()).unwrap();
        let bytes = ek.private_key_bytes();
        let restored = EncryptionKey::from_private_key_bytes(test_did(), bytes).unwrap();
        assert_eq!(ek.public_key_multibase, restored.public_key_multibase);
        assert_eq!(ek.public_key_bytes(), restored.public_key_bytes());
    }

    #[test]
    fn encryption_key_encapsulate_decapsulate_round_trip() {
        let ek = EncryptionKey::generate(test_did()).unwrap();
        let (ciphertext, shared_sender) = ek.encapsulate().unwrap();
        assert_eq!(ciphertext.len(), ML_KEM_768_CIPHERTEXT_LEN);
        let shared_recipient = ek.decapsulate(&ciphertext).unwrap();
        assert_eq!(shared_sender, shared_recipient);
    }

    #[test]
    fn encryption_key_encapsulate_to_matches_public_key() {
        let ek = EncryptionKey::generate(test_did()).unwrap();
        let (ciphertext, shared_sender) =
            EncryptionKey::encapsulate_to(&ek.public_key_bytes()).unwrap();
        let shared_recipient = ek.decapsulate(&ciphertext).unwrap();
        assert_eq!(shared_sender, shared_recipient);
    }

    #[test]
    fn encryption_key_different_pairs_produce_different_secrets() {
        let ek_b = EncryptionKey::generate(test_did2()).unwrap();
        let ek_unrelated = EncryptionKey::generate(test_did()).unwrap();
        let (ciphertext_b, shared_with_b) = ek_b.encapsulate().unwrap();
        let (ciphertext_unrelated, shared_with_unrelated) = ek_unrelated.encapsulate().unwrap();
        assert_ne!(ciphertext_b, ciphertext_unrelated);
        assert_ne!(
            shared_with_b, shared_with_unrelated,
            "different peer keys must yield different secrets"
        );
    }

    #[test]
    fn encryption_key_rejects_wrong_ciphertext_length() {
        let ek = EncryptionKey::generate(test_did()).unwrap();
        assert!(matches!(
            ek.decapsulate(&[0u8; 10]),
            Err(MaError::InvalidKemCiphertextLength)
        ));
    }

    #[test]
    fn encryption_key_validate_passes_for_valid_key() {
        let ek = EncryptionKey::generate(test_did()).unwrap();
        ek.validate().unwrap();
    }
}
