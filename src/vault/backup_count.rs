pub(crate) const DEFAULT: usize = 2;
const MAX: usize = 100;
const OUT_OF_RANGE: &str = "backup count must be between 0 and 100";

pub(crate) fn validate(count: usize) -> Result<usize, &'static str> {
    if count <= MAX {
        Ok(count)
    } else {
        Err(OUT_OF_RANGE)
    }
}

pub(crate) fn from_env() -> Result<Option<usize>, &'static str> {
    let Ok(value) = std::env::var("KEVI_BACKUPS") else {
        return Ok(None);
    };
    parse(&value)
}

fn parse(value: &str) -> Result<Option<usize>, &'static str> {
    let digits = value.strip_prefix('+').unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(None);
    }
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Ok(Some(0));
    }
    let count = digits.parse::<usize>().map_err(|_| OUT_OF_RANGE)?;
    validate(count).map(Some)
}

#[cfg(test)]
#[path = "backup_count_test.rs"]
mod tests;
