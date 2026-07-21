use crate::keccak;

pub fn canonicalize_signature(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("signature is empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace()) {
        return Err("signature must not contain whitespace".to_string());
    }

    let open = trimmed
        .find('(')
        .ok_or_else(|| "signature is missing '('".to_string())?;
    let close = trimmed
        .rfind(')')
        .ok_or_else(|| "signature is missing ')'".to_string())?;
    if close != trimmed.len() - 1 {
        return Err("signature must end with ')'".to_string());
    }
    if open == 0 {
        return Err("signature name is empty".to_string());
    }

    let name = &trimmed[..open];
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err("signature name contains unsupported characters".to_string());
    }

    let params = &trimmed[open + 1..close];
    if !params.is_empty() {
        for part in params.split(',') {
            if part.is_empty() {
                return Err("signature contains an empty parameter".to_string());
            }
            if !part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '[' | ']' | '_'))
            {
                return Err(format!("unsupported parameter type: {part}"));
            }
        }
    }
    Ok(trimmed.to_string())
}

pub fn selector_bytes(signature: &str) -> Result<[u8; 4], String> {
    let canonical = canonicalize_signature(signature)?;
    let digest = keccak::keccak256(canonical.as_bytes());
    Ok([digest[0], digest[1], digest[2], digest[3]])
}

pub fn selector_hex(signature: &str) -> Result<String, String> {
    let selector = selector_bytes(signature)?;
    Ok(format!(
        "0x{:02x}{:02x}{:02x}{:02x}",
        selector[0], selector[1], selector[2], selector[3]
    ))
}
