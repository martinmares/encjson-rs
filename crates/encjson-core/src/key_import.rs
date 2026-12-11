use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_json::Value;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto::{HybridSecureBox, SecureBox, contains_api_version};
use crate::error::Error;
use crate::json_utils::{TransformMode, dotenv_exports, transform_json, transform_json_v3};
use crate::key_store::default_key_dir;
use crate::recipient::{LocalKeyFileV3, RecipientMetadata, compute_key_id};

pub const MAX_KEY_BYTES: usize = 32768;

fn invalid() -> Error {
    Error::InvalidRecipientMetadata("invalid Encjson private key or recipient ID".into())
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn recipient_id(value: &Value) -> Result<String, Error> {
    let id = match RecipientMetadata::parse(value)? {
        RecipientMetadata::LegacyPublicKey(id) => id.to_ascii_lowercase(),
        RecipientMetadata::RecipientKeyV3(r) => r.key_id,
    };
    valid_id(&id).then_some(id).ok_or_else(invalid)
}

/// Legacy files may have an explicit identifier because older releases generated
/// the public and private halves independently.
pub fn inspect(material: &str, expected: Option<&str>) -> Result<(String, &'static str), Error> {
    let material = material.trim();
    if material.len() > MAX_KEY_BYTES {
        return Err(invalid());
    }
    let (id, format) = if material.starts_with('{') {
        let bundle: LocalKeyFileV3 = serde_json::from_str(material).map_err(|_| invalid())?;
        let recipient = bundle.to_recipient_key();
        if bundle.version != 3
            || bundle.algorithm != "ml-kem-768+x25519"
            || compute_key_id(&recipient.to_public_bundle())? != bundle.key_id
        {
            return Err(invalid());
        }
        let crypto = HybridSecureBox::from_bundle(bundle);
        let probe = "Encjson key validation";
        if crypto.decrypt_value(&crypto.encrypt_value(probe)?)? != probe {
            return Err(invalid());
        }
        (recipient.key_id, "v3")
    } else {
        let mut bytes = [0; 32];
        hex::decode_to_slice(material, &mut bytes).map_err(|_| invalid())?;
        let derived = hex::encode(PublicKey::from(&StaticSecret::from(bytes)).as_bytes());
        (expected.unwrap_or(&derived).to_owned(), "legacy")
    };
    if !valid_id(&id) || expected.is_some_and(|expected| id != expected) {
        return Err(invalid());
    }
    Ok((id, format))
}

pub fn decrypt_dotenv(mut value: Value, material: &str) -> Result<String, Error> {
    let id = recipient_id(&value)?;
    match RecipientMetadata::parse(&value)? {
        RecipientMetadata::LegacyPublicKey(public) => {
            inspect(material, Some(&id))?;
            let crypto = if contains_api_version(&value, "1.0") {
                SecureBox::new_api1_from_hex(material.trim(), &public)?
            } else {
                SecureBox::new_from_hex(material.trim(), &public)?
            };
            transform_json(&mut value, &crypto, TransformMode::Decrypt)?;
        }
        RecipientMetadata::RecipientKeyV3(recipient) => {
            let bundle: LocalKeyFileV3 = serde_json::from_str(material)?;
            if bundle.to_recipient_key() != recipient
                || compute_key_id(&recipient.to_public_bundle())? != id
            {
                return Err(invalid());
            }
            transform_json_v3(
                &mut value,
                &HybridSecureBox::from_bundle(bundle),
                TransformMode::Decrypt,
            )?;
        }
    }
    Ok(dotenv_exports(&value)?)
}

pub fn install(
    material: &str,
    expected: Option<&str>,
    dir: Option<&Path>,
) -> Result<PathBuf, Error> {
    let (id, _) = inspect(material, expected)?;
    PreparedKeyFile::new(dir)?.persist(&id, material)
}

/// A private staging file in the local key directory, ready before a remote import.
pub struct PreparedKeyFile(tempfile::NamedTempFile);

impl PreparedKeyFile {
    pub fn new(dir: Option<&Path>) -> Result<Self, Error> {
        let dir = dir.map(Path::to_owned).unwrap_or_else(default_key_dir);
        std::fs::create_dir_all(&dir)?;
        Ok(Self(tempfile::NamedTempFile::new_in(&dir)?))
    }

    pub fn install(self, material: &str, expected: &str) -> Result<PathBuf, Error> {
        let (id, _) = inspect(material, Some(expected))?;
        self.persist(&id, material)
    }

    fn persist(mut self, id: &str, material: &str) -> Result<PathBuf, Error> {
        let dest = self.0.path().with_file_name(id);
        self.0.write_all(material.trim().as_bytes())?;
        self.0.as_file().sync_all()?;
        match self.0.persist_noclobber(&dest) {
            Ok(_) => Ok(dest),
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
                if std::fs::symlink_metadata(&dest)?.file_type().is_file()
                    && std::fs::metadata(&dest)?.len() <= MAX_KEY_BYTES as u64
                    && std::fs::read_to_string(&dest)?.trim() == material.trim()
                {
                    Ok(dest)
                } else {
                    Err(Error::FileAlreadyExists(dest.display().to_string()))
                }
            }
            Err(error) => Err(error.error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_key_pair, generate_v3_key_bundle};
    use serde_json::json;

    #[test]
    fn v3_import_decrypt_and_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = generate_v3_key_bundle().unwrap();
        let material = serde_json::to_string(&bundle).unwrap();
        let id = bundle.key_id.clone();
        let crypto = HybridSecureBox::from_bundle(bundle);
        assert_eq!(inspect(&material, None).unwrap(), (id.clone(), "v3"));
        assert_eq!(
            install(&material, None, Some(dir.path())).unwrap(),
            dir.path().join(&id)
        );
        install(&material, Some(&id), Some(dir.path())).unwrap();
        std::fs::write(dir.path().join(&id), "other material").unwrap();
        assert!(matches!(
            install(&material, None, Some(dir.path())),
            Err(Error::FileAlreadyExists(_))
        ));
        let encrypted = crypto.encrypt_value("sample").unwrap();
        let doc = json!({"_recipient_key":crypto.recipient_key(), "environment":{"KEY":encrypted}});
        assert_eq!(decrypt_dotenv(doc, &material).unwrap(), "KEY=sample\n");
    }

    #[test]
    fn both_legacy_envelopes_use_the_original_public_id() {
        let (private, public) = generate_key_pair();
        for crypto in [
            SecureBox::new_api1_from_hex(&private, &public).unwrap(),
            SecureBox::new_from_hex(&private, &public).unwrap(),
        ] {
            let doc = json!({"_public_key":public,"environment":{"KEY":crypto.encrypt_value("sample").unwrap()}});
            assert_eq!(decrypt_dotenv(doc, &private).unwrap(), "KEY=sample\n");
        }
    }
}
