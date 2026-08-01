mod keccak;
mod selector;

use std::env;

fn usage(program: &str) -> String {
    format!(
        "Usage:\n  {program} selector <signature>\n  {program} hash <text>\n\nCommands:\n  selector  Print the 4-byte selector for an Ethereum function signature.\n  hash      Print the Keccak-256 digest of UTF-8 text.\n\nExamples:\n  {program} selector \"transfer(address,uint256)\"\n  {program} hash hello"
    )
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::new();
    for byte in bytes {
        output.push_str(&format!("{:02x}", byte));
    }
    output
}

fn run(args: &[String], program: &str) -> Result<String, String> {
    if args.is_empty() {
        return Err(usage(program));
    }
    match (args[0].as_str(), args.len()) {
        ("-h" | "--help", 1) => Ok(usage(program)),
        ("selector", 2) => selector::selector_hex(&args[1]),
        ("hash", 2) => Ok(format!("0x{}", hex(&keccak::keccak256(args[1].as_bytes())))),
        _ => Err(usage(program)),
    }
}

fn main() {
    let program = env::args()
        .next()
        .unwrap_or_else(|| "keccak-selector".to_string());
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args, &program) {
        Ok(output) => println!("{output}"),
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{hex, run};

    #[test]
    fn selector_command_returns_known_value() {
        let args = vec![
            "selector".to_string(),
            "transfer(address,uint256)".to_string(),
        ];
        assert_eq!(run(&args, "tool").unwrap(), "0xa9059cbb");
    }

    #[test]
    fn hash_command_returns_full_digest() {
        let args = vec!["hash".to_string(), "hello".to_string()];
        assert_eq!(
            run(&args, "tool").unwrap(),
            "0x1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8"
        );
    }

    #[test]
    fn hex_formats_lowercase() {
        assert_eq!(hex(&[0x00, 0x0f, 0xa5]), "000fa5");
    }
}
