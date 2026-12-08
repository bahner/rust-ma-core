//! COSE object signing and verification for ma actors.
//!
//! ma messages already authenticate the transport hop. A `COSE_Sign1` object
//! carries a signer's statement across relays and can be nested: an inner
//! signed object is preserved byte-for-byte as the `data` of an outer signed
//! object.
//!
//! The signed payload is a CBOR map:
//!
//! ```cbor
//! { "issuer": "did:ma:<runtime>#<fragment>", "data": h'...' }
//! ```
//!
//! The runtime that hosts the signer attests the issuer by signing with its
//! published `#sign` key. The protected COSE `kid` header names that
//! verification method, and [`verify_with_document`] checks that the `kid`
//! belongs to the supplied DID document and that the issuer shares the same
//! base DID.

use ciborium::Value as CborValue;
use coset::{
    iana, CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable,
};
use ml_dsa::{MlDsa65, Signature, Verifier as _};

use crate::{
    did::Did,
    doc::Document,
    error::{Error, Result},
    key::SigningKey,
};

/// Media type for a ma payload that is itself a `COSE_Sign1` object.
pub const CONTENT_TYPE_COSE_SIGN1: &str = "application/cose; cose-type=\"cose-sign1\"";

/// The COSE content-type header value for the ma issuer/data wrapper.
pub const COSE_CONTENT_TYPE_CBOR: &str = "application/cbor";

/// A verified COSE object: the attesting issuer and its inner data bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCose {
    pub issuer: String,
    pub data: Vec<u8>,
}

impl VerifiedCose {
    /// Encode the verified issuer/data pair as the ma COSE payload wrapper.
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_payload(&self.issuer, &self.data)
    }

    /// Decode the ma COSE payload wrapper without verifying a signature.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (issuer, data) = decode_payload(bytes)?;
        Ok(Self { issuer, data })
    }
}

/// Sign `data` as `issuer` using `signing_key`.
///
/// The issuer must share the signing key's base DID. The protected `kid` is
/// always `<signing-key-base>#sign`. The returned object is a tagged
/// `COSE_Sign1`.
pub fn sign_as(signing_key: &SigningKey, issuer: &str, data: &[u8]) -> Result<Vec<u8>> {
    let issuer_did = Did::try_from(issuer).map_err(Error::Validation)?;
    let base_id = signing_key.did.base_id();
    if issuer_did.base_id() != base_id {
        return Err(Error::Cose(format!(
            "issuer '{issuer}' does not belong to signing key base '{base_id}'"
        )));
    }
    let kid = format!("{base_id}#sign");
    let payload = encode_payload(issuer, data)?;

    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::ML_DSA_65)
        .key_id(kid.into_bytes())
        .content_type(COSE_CONTENT_TYPE_CBOR.to_string())
        .build();

    CoseSign1Builder::new()
        .protected(protected)
        .payload(payload)
        .create_signature(&[], |tbs| signing_key.sign(tbs))
        .build()
        .to_tagged_vec()
        .map_err(|error| Error::Cose(format!("encode COSE_Sign1: {error:?}")))
}

/// Verify a tagged or untagged `COSE_Sign1` using an explicit verifying key.
///
/// The caller is responsible for ensuring that `verifying_key` belongs to the
/// DID named by the object's protected `kid`. Use [`verify_with_document`] when
/// the binding should be checked against a resolved DID document.
pub fn verify_with_key(
    cose_bytes: &[u8],
    verifying_key: &ml_dsa::VerifyingKey<MlDsa65>,
) -> Result<VerifiedCose> {
    let cose = decode(cose_bytes)?;
    verify_decoded(&cose, verifying_key)
}

/// Verify a tagged or untagged `COSE_Sign1` against a DID document.
///
/// The document is authenticated here: it must validate and its proof must
/// verify. The protected `kid` must name the document's `#sign` assertion
/// method, and the signed issuer must share the document's base DID.
pub fn verify_with_document(cose_bytes: &[u8], document: &Document) -> Result<VerifiedCose> {
    document.validate()?;
    document.verify()?;

    let cose = decode(cose_bytes)?;
    let kid = signer_kid(&cose)?;
    let kid_did = Did::try_from(kid.as_str()).map_err(Error::Validation)?;
    if kid_did.base_id() != document.id {
        return Err(Error::Cose(format!(
            "COSE kid '{kid}' does not belong to DID document '{}'",
            document.id
        )));
    }
    if !document.assertion_method.iter().any(|id| id == &kid) {
        return Err(Error::Cose(format!(
            "COSE kid '{kid}' does not name an assertion method"
        )));
    }
    let verifying_key = document
        .verification_method_public_key(&kid)
        .map_err(Error::Validation)?;
    verify_decoded(&cose, &verifying_key)
}

/// Read the protected `kid` from a `COSE_Sign1` without verifying its signature.
pub fn peek_signer(cose_bytes: &[u8]) -> Result<String> {
    signer_kid(&decode(cose_bytes)?)
}

fn decode(cose_bytes: &[u8]) -> Result<CoseSign1> {
    CoseSign1::from_tagged_slice(cose_bytes)
        .or_else(|_| CoseSign1::from_slice(cose_bytes))
        .map_err(|error| Error::Cose(format!("decode COSE_Sign1: {error:?}")))
}

fn verify_decoded(
    cose: &CoseSign1,
    verifying_key: &ml_dsa::VerifyingKey<MlDsa65>,
) -> Result<VerifiedCose> {
    let kid = signer_kid(cose)?;
    let kid_did = Did::try_from(kid.as_str()).map_err(Error::Validation)?;
    let expected_kid = format!("{}#sign", kid_did.base_id());
    if kid != expected_kid {
        return Err(Error::Cose(format!(
            "COSE kid '{kid}' is not the runtime signing method '{expected_kid}'"
        )));
    }
    let payload = cose
        .payload
        .as_deref()
        .ok_or_else(|| Error::Cose("detached COSE_Sign1 payloads are not supported".into()))?;
    let signature = Signature::<MlDsa65>::try_from(cose.signature.as_slice())
        .map_err(|_| Error::Cose("invalid ML-DSA-65 signature length".into()))?;
    cose.verify_signature(&[], |_signature_bytes, tbs| {
        verifying_key
            .verify(tbs, &signature)
            .map_err(|_| Error::Cose("ML-DSA-65 signature verification failed".into()))
    })?;

    let (issuer, data) = decode_payload(payload)?;
    let issuer_did = Did::try_from(issuer.as_str()).map_err(Error::Validation)?;
    if issuer_did.base_id() != kid_did.base_id() {
        return Err(Error::Cose(format!(
            "issuer '{issuer}' does not belong to signing DID '{kid}'"
        )));
    }

    Ok(VerifiedCose { issuer, data })
}

fn signer_kid(cose: &CoseSign1) -> Result<String> {
    if !cose.protected.header.crit.is_empty() {
        return Err(Error::Cose(
            "COSE critical header parameters are not supported".into(),
        ));
    }
    if cose.unprotected.alg.is_some() || !cose.unprotected.key_id.is_empty() {
        return Err(Error::Cose(
            "COSE alg and kid must be in the protected header".into(),
        ));
    }
    let algorithm = cose
        .protected
        .header
        .alg
        .as_ref()
        .ok_or_else(|| Error::Cose("COSE_Sign1 has no protected algorithm".into()))?;
    if !matches!(
        algorithm,
        coset::RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ML_DSA_65)
    ) {
        return Err(Error::Cose(format!(
            "unsupported COSE algorithm {algorithm:?}; expected ML-DSA-65"
        )));
    }
    let kid = &cose.protected.header.key_id;
    if kid.is_empty() {
        return Err(Error::Cose("COSE_Sign1 has no protected kid".into()));
    }
    String::from_utf8(kid.clone())
        .map_err(|_| Error::Cose("COSE_Sign1 kid is not valid UTF-8".into()))
}

fn encode_payload(issuer: &str, data: &[u8]) -> Result<Vec<u8>> {
    // Deterministic CBOR: shorter key first, then bytewise.
    let value = CborValue::Map(vec![
        (
            CborValue::Text("data".to_string()),
            CborValue::Bytes(data.to_vec()),
        ),
        (
            CborValue::Text("issuer".to_string()),
            CborValue::Text(issuer.to_string()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&value, &mut out)
        .map_err(|error| Error::CborEncode(error.to_string()))?;
    Ok(out)
}

fn decode_payload(payload: &[u8]) -> Result<(String, Vec<u8>)> {
    let value: CborValue =
        ciborium::de::from_reader(payload).map_err(|error| Error::CborDecode(error.to_string()))?;
    let CborValue::Map(entries) = value else {
        return Err(Error::Cose("COSE payload must be a CBOR map".into()));
    };

    let mut issuer: Option<String> = None;
    let mut data: Option<Vec<u8>> = None;
    for (label, value) in entries {
        let CborValue::Text(label) = label else {
            return Err(Error::Cose("COSE payload map keys must be text".into()));
        };
        match label.as_str() {
            "issuer" => {
                let CborValue::Text(value) = value else {
                    return Err(Error::Cose("COSE payload 'issuer' must be text".into()));
                };
                if issuer.replace(value).is_some() {
                    return Err(Error::Cose("COSE payload has duplicate 'issuer'".into()));
                }
            }
            "data" => {
                let CborValue::Bytes(value) = value else {
                    return Err(Error::Cose("COSE payload 'data' must be bytes".into()));
                };
                if data.replace(value).is_some() {
                    return Err(Error::Cose("COSE payload has duplicate 'data'".into()));
                }
            }
            other => {
                return Err(Error::Cose(format!(
                    "COSE payload has unknown field '{other}'"
                )))
            }
        }
    }

    let issuer = issuer.ok_or_else(|| Error::Cose("COSE payload is missing 'issuer'".into()))?;
    let data = data.ok_or_else(|| Error::Cose("COSE payload is missing 'data'".into()))?;
    Ok((issuer, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use coset::{CborSerializable, TaggedCborSerializable};

    fn identity() -> (SigningKey, Document) {
        let generated = crate::generate_identity_from_secret([7u8; 32]).expect("generate identity");
        let seed: [u8; 32] = hex::decode(&generated.signing_private_key_hex)
            .expect("seed hex")
            .try_into()
            .expect("32-byte seed");
        let key =
            SigningKey::from_private_key_bytes(generated.subject_url, seed).expect("signing key");
        (key, generated.document)
    }

    #[test]
    fn round_trips_issuer_and_data() {
        let (key, document) = identity();
        let issuer = format!("{}#alice", document.id);
        let signed = sign_as(&key, &issuer, b"hello").expect("sign");
        let verified = verify_with_document(&signed, &document).expect("verify");
        assert_eq!(verified.issuer, issuer);
        assert_eq!(verified.data, b"hello");
        assert_eq!(
            peek_signer(&signed).expect("kid"),
            format!("{}#sign", document.id)
        );
    }

    #[test]
    fn accepts_untagged_cose_sign1() {
        let (key, document) = identity();
        let signed = sign_as(&key, &document.id, b"hello").expect("sign");
        let untagged = CoseSign1::from_tagged_slice(&signed)
            .expect("decode tagged")
            .to_vec()
            .expect("encode untagged");
        let verified = verify_with_document(&untagged, &document).expect("verify");
        assert_eq!(verified.data, b"hello");
    }

    #[test]
    fn rejects_tampered_payload() {
        let (key, document) = identity();
        let signed = sign_as(&key, &document.id, b"hello").expect("sign");
        let mut cose = CoseSign1::from_tagged_slice(&signed).expect("decode");
        cose.payload = Some(encode_payload(&document.id, b"evil").expect("payload"));
        let tampered = cose.to_tagged_vec().expect("encode");
        assert!(verify_with_document(&tampered, &document).is_err());
    }

    #[test]
    fn rejects_a_different_document() {
        let (key, document) = identity();
        let (_other_key, other_document) = identity();
        let signed = sign_as(&key, &document.id, b"hello").expect("sign");
        assert!(verify_with_document(&signed, &other_document).is_err());
    }

    #[test]
    fn rejects_an_issuer_from_another_base() {
        let (key, document) = identity();
        let signed = sign_as(&key, &document.id, b"hello").expect("sign");
        let mut cose = CoseSign1::from_tagged_slice(&signed).expect("decode");
        cose.payload = Some(encode_payload("did:ma:someoneelse#room", b"hello").expect("payload"));
        let tampered = cose.to_tagged_vec().expect("encode");
        assert!(verify_with_document(&tampered, &document).is_err());
    }

    #[test]
    fn rejects_a_kid_that_is_not_an_assertion_method() {
        let (key, document) = identity();
        let issuer = document.id.clone();
        let payload = encode_payload(&issuer, b"hello").expect("payload");
        let protected = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ML_DSA_65)
            .key_id(format!("{}#other", document.id).into_bytes())
            .build();
        let signed = CoseSign1Builder::new()
            .protected(protected)
            .payload(payload)
            .create_signature(&[], |tbs| key.sign(tbs))
            .build()
            .to_tagged_vec()
            .expect("encode");
        assert!(verify_with_document(&signed, &document).is_err());
    }

    #[test]
    fn rejects_a_payload_missing_issuer_or_data() {
        let value = CborValue::Map(vec![(
            CborValue::Text("issuer".to_string()),
            CborValue::Text("did:ma:test".to_string()),
        )]);
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&value, &mut bytes).expect("encode");
        assert!(decode_payload(&bytes).is_err());
    }

    #[test]
    fn rejects_a_document_with_an_invalid_proof() {
        let (key, mut document) = identity();
        let signed = sign_as(&key, &document.id, b"hello").expect("sign");
        document.updated_at = "2020-01-01T00:00:00Z".to_string();
        assert!(verify_with_document(&signed, &document).is_err());
    }

    #[test]
    fn verify_with_key_rejects_a_kid_that_is_not_sign() {
        let (key, document) = identity();
        let payload = encode_payload(&document.id, b"hello").expect("payload");
        let protected = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ML_DSA_65)
            .key_id(format!("{}#other", document.id).into_bytes())
            .build();
        let signed = CoseSign1Builder::new()
            .protected(protected)
            .payload(payload)
            .create_signature(&[], |tbs| key.sign(tbs))
            .build()
            .to_tagged_vec()
            .expect("encode");
        assert!(verify_with_key(&signed, &key.verifying_key()).is_err());
    }

    #[test]
    fn rejects_a_critical_header_extension() {
        let (key, document) = identity();
        let payload = encode_payload(&document.id, b"hello").expect("payload");
        let protected = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ML_DSA_65)
            .key_id(format!("{}#sign", document.id).into_bytes())
            .add_critical(iana::HeaderParameter::CounterSignature)
            .build();
        let signed = CoseSign1Builder::new()
            .protected(protected)
            .payload(payload)
            .create_signature(&[], |tbs| key.sign(tbs))
            .build()
            .to_tagged_vec()
            .expect("encode");
        assert!(verify_with_document(&signed, &document).is_err());
    }

    #[test]
    fn rejects_alg_or_kid_in_the_unprotected_header() {
        let (key, document) = identity();
        let payload = encode_payload(&document.id, b"hello").expect("payload");
        let protected = HeaderBuilder::new()
            .algorithm(iana::Algorithm::ML_DSA_65)
            .key_id(format!("{}#sign", document.id).into_bytes())
            .build();
        let unprotected = HeaderBuilder::new()
            .key_id(b"did:ma:elsewhere#sign".to_vec())
            .build();
        let signed = CoseSign1Builder::new()
            .protected(protected)
            .unprotected(unprotected)
            .payload(payload)
            .create_signature(&[], |tbs| key.sign(tbs))
            .build()
            .to_tagged_vec()
            .expect("encode");
        assert!(verify_with_document(&signed, &document).is_err());
    }

    #[test]
    fn rejects_a_protected_header_with_duplicate_labels() {
        let duplicate = CborValue::Map(vec![
            (
                CborValue::Integer(1.into()),
                CborValue::Integer((-49).into()),
            ),
            (
                CborValue::Integer(1.into()),
                CborValue::Integer((-49).into()),
            ),
        ]);
        let mut protected = Vec::new();
        ciborium::ser::into_writer(&duplicate, &mut protected).expect("protected header");

        let outer = CborValue::Tag(
            18,
            Box::new(CborValue::Array(vec![
                CborValue::Bytes(protected),
                CborValue::Map(Vec::new()),
                CborValue::Bytes(b"payload".to_vec()),
                CborValue::Bytes(Vec::new()),
            ])),
        );
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&outer, &mut bytes).expect("cose");

        assert!(decode(&bytes).is_err());
    }
}
