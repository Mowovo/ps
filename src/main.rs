use rand::Rng;
use std::io::{self, Write};

// ---------- 输入工具：只去掉行尾换行符，保留其他字符 ----------
fn read_line_raw() -> Option<String> {
    let mut s = String::new();
    match io::stdin().read_line(&mut s) {
        Ok(0) => None, // EOF
        Ok(_) => {
            if s.ends_with('\n') {
                s.pop();
                if s.ends_with('\r') {
                    s.pop();
                }
            }
            Some(s)
        }
        Err(_) => None,
    }
}

fn is_ascii(text: &str) -> bool {
    text.is_ascii()
}

// ---------- 单字符加解密 ----------
fn encrypt_char(c: char) -> (String, u32) {
    let mut rng = rand::thread_rng();
    let shift: u32 = rng.gen_range(1..=9);
    // ASCII 字符 + 1~9 后仍在 2 位十六进制范围内
    let hex_str = format!("{:02x}", (c as u32) + shift);
    (hex_str, shift)
}

fn decrypt_char(hex: &str, shift: u32) -> Result<char, String> {
    let value = u32::from_str_radix(hex, 16).map_err(|_| "十六进制格式错误".to_string())?;
    if value < shift {
        return Err("密文值小于密钥".to_string());
    }
    char::from_u32(value - shift).ok_or_else(|| "无法转换为字符".to_string())
}

// ---------- 1~2 位无意义随机数 ----------
fn make_noise() -> String {
    let mut rng = rand::thread_rng();
    let len: usize = rng.gen_range(1..=2);
    (0..len)
        .map(|_| {
            let d: u32 = rng.gen_range(0..=9);
            d.to_string()
        })
        .collect()
}

// ---------- 加密：密文 + 密钥 + 随机数 ----------
fn encrypt(text: &str) -> Result<String, String> {
    if text.is_empty() {
        return Err("明文不能为空".to_string());
    }
    let mut encrypted = String::new();
    let mut key_str = String::new();
    for c in text.chars() {
        let (hex, shift) = encrypt_char(c);
        encrypted.push_str(&hex);
        key_str.push_str(&shift.to_string());
    }
    let noise = make_noise();
    Ok(format!("{}{}{}", encrypted, key_str, noise))
}

// ---------- 解密：根据总长度推断随机数位数 ----------
fn decrypt(combined: &str) -> Result<String, String> {
    let combined = combined.trim();
    if combined.is_empty() {
        return Err("密文不能为空".to_string());
    }

    let total_len = combined.len();
    // 总长度 = 3n + r，r ∈ {1, 2}，所以 total_len % 3 就是随机数位数
    let noise_len = total_len % 3;
    if noise_len == 0 {
        return Err("密文格式错误".to_string());
    }
    let n = (total_len - noise_len) / 3;
    if n == 0 {
        return Err("密文格式错误".to_string());
    }

    let encrypted_part = &combined[..2 * n];
    let key_part = &combined[2 * n..3 * n];
    let noise_part = &combined[3 * n..];

    if noise_part.len() != noise_len || !noise_part.chars().all(|c| c.is_ascii_digit()) {
        return Err("随机位格式错误".to_string());
    }
    if key_part.len() != n || !key_part.chars().all(|c| ('1'..='9').contains(&c)) {
        return Err("密钥格式错误".to_string());
    }
    if !encrypted_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("密文格式错误".to_string());
    }

    let key_bytes = key_part.as_bytes();
    let mut decrypted = String::new();
    for i in 0..n {
        let hex_pair = &encrypted_part[2 * i..2 * i + 2];
        let shift = (key_bytes[i] - b'0') as u32;
        let c = decrypt_char(hex_pair, shift)?;
        decrypted.push(c);
    }
    Ok(decrypted)
}

// ---------- 主循环 ----------
fn main() {
    loop {
        print!("mode:");
        io::stdout().flush().ok();

        let mode = match read_line_raw() {
            Some(s) => s,
            None => break,
        };
        let mode = mode.trim();

        match mode {
            "read" => {
                print!("text:");
                io::stdout().flush().ok();
                let input = match read_line_raw() {
                    Some(s) => s,
                    None => break,
                };
                if !is_ascii(&input) {
                    eprintln!("error: 输入包含非 ASCII 字符");
                    continue;
                }
                match decrypt(&input) {
                    Ok(result) => println!("word:{}", result),
                    Err(e) => eprintln!("error: {}", e),
                }
            }
            "send" => {
                print!("text:");
                io::stdout().flush().ok();
                let input = match read_line_raw() {
                    Some(s) => s,
                    None => break,
                };
                if !is_ascii(&input) {
                    eprintln!("error: 输入包含非 ASCII 字符");
                    continue;
                }
                match encrypt(&input) {
                    Ok(result) => println!("word:{}", result),
                    Err(e) => eprintln!("error: {}", e),
                }
            }
            _ => break,
        }
    }
}
