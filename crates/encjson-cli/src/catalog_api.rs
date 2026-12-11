use std::io::{self, Read};

use clap::ValueEnum;
use encjson_core::{error::Error, key_import};
use serde::Deserialize;
use serde_json::{Value, json};

const MAX_REQUEST: u64 = 2 * 1024 * 1024;

#[derive(Clone, Debug, ValueEnum)]
pub(crate) enum Operation {
    Protocol,
    Inspect,
    RecipientId,
    Decrypt,
}

#[derive(Deserialize)]
struct Inspect {
    material: String,
    key_id: Option<String>,
}

#[derive(Deserialize)]
struct Decrypt {
    document: Value,
    material: String,
}

fn invalid() -> Error {
    Error::Http("Invalid Encjson catalog request or key material".into())
}

pub(crate) fn run(operation: Operation) -> Result<(), Error> {
    let output = if matches!(operation, Operation::Protocol) {
        json!({"protocol":1})
    } else {
        let mut bytes = Vec::new();
        io::stdin()
            .lock()
            .take(MAX_REQUEST + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_REQUEST {
            return Err(invalid());
        }
        match operation {
            Operation::Protocol => unreachable!(),
            Operation::Inspect => {
                let input: Inspect = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
                let (id, format) = key_import::inspect(&input.material, input.key_id.as_deref())
                    .map_err(|_| invalid())?;
                json!({"id":id,"format":format})
            }
            Operation::RecipientId => {
                let input: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
                json!(key_import::recipient_id(&input).map_err(|_| invalid())?)
            }
            Operation::Decrypt => {
                let input: Decrypt = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
                json!(
                    key_import::decrypt_dotenv(input.document, &input.material)
                        .map_err(|_| invalid())?
                )
            }
        }
    };
    serde_json::to_writer(io::stdout().lock(), &output)?;
    Ok(())
}
