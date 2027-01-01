//! Optional receiver telemetry. Only the explicitly selected console is opened.
use std::{
    fs::File,
    io::{Read, Write},
};
type Snapshot = [u32; 14];

pub(super) struct Monitor {
    file: File,
    start: Snapshot,
}

fn parse(line: &str) -> Result<Snapshot, String> {
    let mut values = line.split_ascii_whitespace();
    let mut words = [0; 14];
    for word in &mut words {
        *word = values
            .next()
            .filter(|s| s.len() == 8)
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .ok_or("expected 14 hex words from receiver Q command")?;
    }
    if values.next().is_some() {
        return Err("extra receiver data".into());
    }
    Ok(words)
}

fn query(file: &mut File) -> Result<Snapshot, String> {
    file.write_all(b"Q").map_err(|e| e.to_string())?;
    let mut bytes = [0; 160];
    let mut n = 0;
    while n < bytes.len() {
        let count = file.read(&mut bytes[n..]).map_err(|e| e.to_string())?;
        if count == 0 {
            break;
        }
        n += count;
        if bytes[..n].contains(&b'\n') {
            return parse(std::str::from_utf8(&bytes[..n]).map_err(|_| "invalid console response")?);
        }
    }
    Err("receiver Q timeout or incomplete response".into())
}

#[cfg(windows)]
fn open(port: &str) -> Result<File, String> {
    use std::ffi::c_void;
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    #[link(name = "kernel32")]
    extern "system" {
        fn SetCommTimeouts(h: *mut c_void, timeouts: *const [u32; 5]) -> i32;
        fn EscapeCommFunction(h: *mut c_void, code: u32) -> i32;
        fn PurgeComm(h: *mut c_void, flags: u32) -> i32;
    }
    let num = port
        .strip_prefix("COM")
        .and_then(|n| n.parse::<u16>().ok())
        .filter(|&n| n > 0)
        .ok_or("expected COM port number")?;
    let file = File::options()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(format!(r"\\.\COM{num}"))
        .map_err(|e| format!("{port}: {e}"))?;
    let h = file.as_raw_handle();
    // SAFETY: file owns this exclusive handle throughout. COMMTIMEOUTS
    // contains five consecutive DWORDs. Bound reads and writes and set DTR.
    unsafe {
        if SetCommTimeouts(h, &[20, 0, 500, 0, 500]) == 0 || EscapeCommFunction(h, 5) == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
        if PurgeComm(h, 8) == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    Ok(file)
}
#[cfg(not(windows))]
fn open(_: &str) -> Result<File, String> {
    Err("s32 console support requires Windows".into())
}

pub(super) fn start(spec: &str) -> Result<Monitor, String> {
    let mut file = open(
        spec.strip_prefix("s32:")
            .ok_or("expected --rx-stats s32:COM<number>")?,
    )?;
    let start = query(&mut file)?;
    Ok(Monitor { file, start })
}
impl Monitor {
    pub(super) fn finish(mut self, token: u32, frames: u64) -> Result<(bool, String), String> {
        let end = query(&mut self.file)?;
        if end[5] != token {
            return Err(
                "receiver did not confirm the empty route token; verify console selection".into(),
            );
        }
        Ok(report(self.start, end, frames))
    }
}
fn report(a: Snapshot, z: Snapshot, frames: u64) -> (bool, String) {
    let delta = |i: usize| z[i].wrapping_sub(a[i]);
    let accepted = delta(6);
    let late = delta(12) as u16;
    let early = ((z[12] >> 16) as u16).wrapping_sub((a[12] >> 16) as u16);
    let misses = delta(8);
    let token = delta(13);
    let stalls = delta(3);
    let lost = u64::from(delta(9)) + u64::from(delta(10));
    let drops = delta(11);
    let pass = accepted == frames as u32
        && late == 0
        && early == 0
        && misses == 0
        && token == 0
        && stalls == 0
        && lost == 0
        && drops == 0;
    (
        pass,
        format!(
            r#"{{"accepted":{accepted},"late":{late},"early":{early},"token_rejects":{token},"misses":{misses},"stalls":{stalls},"tx_lost":{lost},"ctrl_drops":{drops},"stack_free":{},"pass":{pass}}}"#,
            z[1]
        ),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrap_and_unrelated_rejects() {
        let mut a = [0; 14];
        a[6] = u32::MAX;
        let mut z = a;
        z[6] = 2;
        z[7] = 3000;
        assert!(report(a, z, 3).0);
        assert!(!report(a, z, 4).0);
        for i in [3, 8, 9, 10, 11, 12, 13] {
            let mut bad = z;
            bad[i] = 1;
            assert!(!report(a, bad, 3).0);
        }
        a[12] = 0x0001ffff;
        z[12] = 0x00010000;
        let (_, s) = report(a, z, 3);
        assert!(s.contains(r#""late":1,"early":0"#));
        assert!(parse(&"00000000 ".repeat(12)).is_err());
    }
}
