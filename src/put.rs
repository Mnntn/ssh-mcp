//! Writing a whole file on a server: `ssh_upload_file` and `ssh_write_file`.
//!
//! The data goes to the stdin of a shell script. It is staged next to the
//! target, its size is checked, and `mv` puts it in place, so a dropped
//! connection never leaves half a file.

use rmcp::ErrorData;

use crate::policy::shell_quote;
use crate::server::SshMcpServer;
use crate::state::EXEC_REFUSED;

/// Options of one write.
#[derive(Default)]
pub(crate) struct Put<'a> {
    pub path: &'a str,
    /// Mode for `chmod`, already checked. Without it an existing file keeps
    /// its mode and a new one gets the server's default.
    pub mode: Option<&'a str>,
    /// Keep a copy of the previous file.
    pub backup: bool,
    pub sudo: bool,
}

/// First line of the script's output: a POSIX shell runs on the server.
const READY: &str = "ssh-mcp-ready";

const TIMEOUT_MS: u64 = 3_600_000;

/// What became of a write.
pub(crate) enum Outcome {
    /// Notes for the caller, such as the path of the backup.
    Done(String),
    /// The server ran no shell script, as an SFTP-only account does.
    /// Nothing was changed.
    NoShell(String),
}

/// `~/x` for a server: commands and SFTP start in the home directory, and
/// quoting stops tilde expansion.
pub(crate) fn remote_path(path: &str) -> &str {
    match path {
        "~" | "~/" => ".",
        _ => path.strip_prefix("~/").unwrap_or(path),
    }
}

/// The script. `size` is the number of bytes that must arrive.
///
/// - A symlink stays; its target is replaced.
/// - The staged file is private while it is written. Only then it gets the
///   owner, group and mode of the old one.
/// - When we could not give the new file its old owner or group, when the old
///   one has an ACL or a second hard link, or when we may not create files in the directory, the old
///   file is rewritten in place.
fn script(p: &Put, size: usize, id: &str) -> String {
    // `=rw` stands for the default mode of a new file: chmod applies the umask.
    let numeric = p
        .mode
        .filter(|m| m.starts_with(|c: char| c.is_ascii_digit()));
    // Without a mode it is made as any other file, so the default ACL of its
    // directory counts too.
    let (new_mode, old_mode) = match (numeric, p.mode) {
        (Some(m), _) => (format!("chmod {m} \"$t\""), m.to_string()),
        (None, Some(m)) => (
            format!("chmod =rw,{m} \"$t\""),
            format!("$(mode \"$d\"),{m}"),
        ),
        (None, None) => (":".into(), "$(mode \"$d\")".into()),
    };
    let backup = if p.backup {
        format!("  cp -p -- \"$d\" \"$d.bak-{id}\"\n  echo \"backup: $d.bak-{id}\"\n")
    } else {
        String::new()
    };
    let script = format!(
        r#"set -eu
echo {READY}
d={path}
case "$d" in -*) d="./$d" ;; esac
if [ -L "$d" ]; then d=$(readlink -f -- "$d"); fi
case "$d" in */*) dir="${{d%/*}}/" ;; *) dir=./ ;; esac
if [ ! -d "$dir" ]; then echo "no such directory: $dir" >&2; exit 1; fi
old=; place=
if [ -e "$d" ]; then
  if [ ! -f "$d" ]; then echo "not a regular file: $d" >&2; exit 1; fi
  old=1
  if [ ! -O "$d" ] && [ "$(id -u)" != 0 ]; then
    place=1
{not_owner}  fi
fi
t=
# "rwxr-x---" of `ls` as an argument of `chmod`.
mode() {{
  ls -ldn -- "$1" | head -n 1 | sed "s/^.\(...\)\(...\)\(...\).*/u=\1,g=\2,o=\3/; s/-//g; s/s/xs/g; s/S/s/g; s/t/x/; s/T//"
}}
ids() {{ ls -ldn -- "$1" | {{ read -r _ _ u g _; echo "$u:$g"; }}; }}
acl() {{ case "$(ls -ldn -- "$1")" in ??????????+*) ;; *) return 1 ;; esac; }}
# `mktemp` and not umask: a default ACL of the directory overrides the umask.
new() {{
  if [ -n "${{old}}{mode}" ]; then t=$(mktemp "$dir.ssh-mcp-XXXXXX"); return; fi
  t="$dir.ssh-mcp-{id}"
  : > "$t"
}}
trap 'rm -f -- "$t"' EXIT
trap 'exit 143' HUP INT TERM
if [ -z "$place" ] && ! new 2>/dev/null; then
  if [ -z "$old" ]; then echo "cannot create a file in $dir" >&2; exit 1; fi
  place=1
fi
if [ -n "$place" ]; then
  if [ ! -w "$d" ] && [ ! -O "$d" ]; then echo "no permission to write $d" >&2; exit 1; fi
  t=$(mktemp)
fi
cat > "$t"
got=$(wc -c < "$t")
if [ "$got" -ne {size} ]; then echo "got $got of {size} bytes; nothing was changed" >&2; exit 1; fi
if [ -n "$old" ]; then :
{backup}  # Entries that the staged file got from its directory are not of the old one.
  if acl "$d" || acl "$t"; then place=1; fi
  # Its other names must see the new content too.
  if [ "$(ls -ldn -- "$d" | {{ read -r _ n _; echo "$n"; }})" != 1 ]; then place=1; fi
  if [ -z "$place" ] && [ "$(ids "$d")" != "$(ids "$t")" ]; then
    chown "$(ids "$d")" "$t" 2>/dev/null || place=1
  fi
fi
if [ -z "$place" ]; then
  if [ -n "$old" ]; then chmod "{old_mode}" "$t"; else {new_mode}; fi
  mv -f -- "$t" "$d"
  exit
fi
# The file is open before it gets its mode, so the mode may forbid writing.
mode={place_mode}
if [ ! -w "$d" ]; then chmod u+w "$d"; fi
trap '' HUP INT TERM
if {{ {{ [ -z "$mode" ] || chmod "$mode" "$d"; }} && cat "$t"; }} > "$d"; then
  # The write cleared setuid and setgid.
  [ -z "$mode" ] || chmod "$mode" "$d"
  echo "rewritten in place, to keep its owner, group, ACL or hard links"
else
  trap - EXIT
  echo "the rewrite of $d failed and left it incomplete; the whole new content is in $t" >&2
  exit 1
fi
"#,
        path = shell_quote(remote_path(p.path)),
        mode = p.mode.unwrap_or_default(),
        // Only the owner may change the mode: refuse before anything is written.
        not_owner = if p.mode.is_some() {
            "    echo \"another user owns $d: cannot set permissions, nothing was changed\" >&2; exit 1\n"
        } else {
            ""
        },
        // Without a new mode ours gets its own again, but only if the write
        // changes it: files in /proc/sys refuse any chmod.
        place_mode = match p.mode {
            Some(_) => format!("\"{old_mode}\""),
            None =>
                "; if [ -O \"$d\" ] && { [ ! -w \"$d\" ] || [ -u \"$d\" ] || [ -g \"$d\" ]; }; \
                     then mode=$(mode \"$d\"); fi"
                    .into(),
        },
    );
    format!(
        "{}sh -c {}",
        if p.sudo { "sudo -n " } else { "" },
        shell_quote(&script)
    )
}

impl SshMcpServer {
    pub(crate) async fn put(
        &self,
        server: &str,
        p: &Put<'_>,
        data: &[u8],
    ) -> Result<Outcome, ErrorData> {
        let id = &uuid::Uuid::new_v4().simple().to_string()[..12];
        let command = script(p, data.len(), id);
        let (code, out, err) = self
            .exec_input(server, &command, Some(data), TIMEOUT_MS, 20_000)
            .await
            .or_else(|e| match e.message.contains(EXEC_REFUSED) {
                true => Ok((-1, String::new(), EXEC_REFUSED.into())),
                false => Err(e),
            })?;
        // A login message may come before the marker.
        let Some((_, notes)) = out.split_once(READY) else {
            return Ok(Outcome::NoShell(format!(
                "the server did not run the script (exit {code}): {out}{err}"
            )));
        };
        if code != 0 {
            return Err(ErrorData::internal_error(
                format!("cannot write '{}' on {server} (exit {code}): {err}", p.path),
                None,
            ));
        }
        Ok(Outcome::Done(notes.trim().to_string()))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::server::tests::{owner, start_shell_server};
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &std::path::Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[tokio::test]
    async fn a_write_replaces_the_file_and_keeps_its_mode() {
        let (port, _) = start_shell_server().await;
        let (mcp, dir) = owner("itest-put", port);
        let file = dir.join("it's a file");
        let path = file.display().to_string();
        let put = |p: Put<'static>, data: Vec<u8>| {
            let (mcp, path) = (mcp.clone(), path.clone());
            async move {
                let p = Put { path: &path, ..p };
                match mcp.put("itest-put", &p, &data).await? {
                    Outcome::Done(notes) => Ok(notes),
                    Outcome::NoShell(e) => panic!("{e}"),
                }
            }
        };

        // Larger than one SSH window, with every byte value.
        let big: Vec<u8> = (0..5_000_000u32).map(|i| (i % 256) as u8).collect();
        put(Put::default(), big.clone()).await.unwrap();
        assert!(std::fs::read(&file).unwrap() == big);

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        let notes = put(
            Put {
                backup: true,
                ..Put::default()
            },
            b"two".to_vec(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"two");
        assert_eq!(mode(&file), 0o640);
        let copy = notes.strip_prefix("backup: ").unwrap();
        assert!(std::fs::read(copy).unwrap() == big);

        put(
            Put {
                mode: Some("600"),
                ..Put::default()
            },
            Vec::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            (std::fs::read(&file).unwrap(), mode(&file)),
            (vec![], 0o600)
        );

        // A link stays a link.
        let target = dir.join("target");
        std::fs::rename(&file, &target).unwrap();
        std::os::unix::fs::symlink(&target, &file).unwrap();
        put(Put::default(), b"via link".to_vec()).await.unwrap();
        assert!(std::fs::symlink_metadata(&file).unwrap().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"via link");

        // A refusal comes back at once, also with much data to send.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        let e: ErrorData = put(Put::default(), big).await.unwrap_err();
        assert!(e.message.contains("not a regular file"), "{e}");

        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with(".ssh-mcp-"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        std::fs::remove_dir_all(dir).ok();
    }

    /// Tests share a directory, so each write needs its own staged file.
    fn test_id() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    fn run(script: String, data: &[u8]) -> (bool, String) {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        (out.status.success(), text)
    }

    /// The commands of a test: a script with `from` replaced by `to`.
    fn patched(p: &Put, size: usize, from: &str, to: &str) -> String {
        let script = script(p, size, &test_id());
        assert!(script.contains(from), "{script}");
        script.replace(from, to)
    }

    #[test]
    fn modes_of_new_and_read_only_files() {
        let file = std::env::temp_dir().join(format!("smt-{}", uuid::Uuid::new_v4().simple()));
        let path = file.display().to_string();
        let write = |mode| {
            let p = Put {
                path: &path,
                mode,
                ..Put::default()
            };
            let umask = format!("umask 022; {}", script(&p, 3, &test_id()));
            let (ok, out) = run(umask, b"new");
            assert!(ok, "{out}");
        };
        for (m, want) in [
            (None, 0o644),
            (Some("400"), 0o400),
            (Some("+x"), 0o755),
            (Some("go-rwx"), 0o600),
        ] {
            write(m);
            assert_eq!(mode(&file), want, "{m:?}");
            std::fs::remove_file(&file).unwrap();
        }
        // A read-only file of ours keeps its mode.
        std::fs::write(&file, "old").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        write(None);
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        assert_eq!(mode(&file), 0o444);
        std::fs::remove_file(&file).unwrap();
    }

    /// `cp -p` drops a group we are not in; the file must keep it.
    #[test]
    fn a_file_with_a_foreign_group_is_rewritten_in_place() {
        use std::os::unix::fs::MetadataExt;
        let file = std::env::temp_dir().join(format!("smt-{}", uuid::Uuid::new_v4().simple()));
        std::fs::write(&file, "old text").unwrap();
        let inode = std::fs::metadata(&file).unwrap().ino();
        let path = file.display().to_string();
        let p = Put {
            path: &path,
            mode: Some("400"),
            ..Put::default()
        };
        let differ = r#"[ "$(ids "$d")" != "$(ids "$t")" ]"#;
        let differ = patched(&p, 3, differ, "true").replace("chown ", "false ");
        let (ok, out) = run(differ, b"new");
        assert!(ok && out.contains("rewritten in place"), "{out}");
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        assert_eq!(mode(&file), 0o400);
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);
        std::fs::remove_file(&file).unwrap();
    }

    #[tokio::test]
    async fn a_server_that_refuses_commands_is_known_at_once() {
        let (port, _) = crate::server::tests::start_server().await;
        let (mcp, dir) = owner("itest-refuse", port);
        let e = mcp.exec("itest-refuse", "refuse", 60_000).await;
        assert!(e.unwrap_err().message.contains(EXEC_REFUSED));
        std::fs::remove_dir_all(dir).ok();
    }

    /// Another user's file that we may write to: the same inode stays.
    #[test]
    fn a_file_of_another_owner_is_rewritten_in_place() {
        use std::os::unix::fs::MetadataExt;
        let file = std::env::temp_dir().join(format!("smt-{}", uuid::Uuid::new_v4().simple()));
        std::fs::write(&file, "a longer old text").unwrap();
        let inode = std::fs::metadata(&file).unwrap().ino();
        let path = file.display().to_string();
        let p = Put {
            path: &path,
            ..Put::default()
        };
        let check = r#"[ ! -O "$d" ] && [ "$(id -u)" != 0 ]"#;
        let script = script(&p, 3, &test_id());
        assert!(script.contains(check));
        let (ok, out) = run(script.replace(check, "true"), b"new");
        assert!(ok && out.contains("rewritten in place"), "{out}");
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);

        let p = Put {
            mode: Some("600"),
            ..p
        };
        let script = super::script(&p, 3, &test_id()).replace(check, "true");
        let (ok, out) = run(script, b"bad");
        assert!(!ok && out.contains("cannot set permissions"), "{out}");
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        std::fs::remove_file(&file).ok();
    }

    #[test]
    fn every_name_of_a_file_sees_the_new_content() {
        let file = std::env::temp_dir().join(format!("smt-{}", uuid::Uuid::new_v4().simple()));
        let other = file.with_extension("link");
        std::fs::write(&file, "old").unwrap();
        std::fs::hard_link(&file, &other).unwrap();
        let path = file.display().to_string();
        let p = Put {
            path: &path,
            ..Put::default()
        };
        let (ok, out) = run(script(&p, 3, &test_id()), b"new");
        assert!(ok && out.contains("rewritten in place"), "{out}");
        assert_eq!(std::fs::read(&other).unwrap(), b"new");
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_file(&other).unwrap();
    }

    /// The connection drops during the transfer: EOF comes early.
    #[test]
    fn a_short_transfer_changes_nothing() {
        let file = std::env::temp_dir().join(format!("smt-{}", uuid::Uuid::new_v4().simple()));
        std::fs::write(&file, "old").unwrap();
        let path = file.display().to_string();
        let p = Put {
            path: &path,
            ..Put::default()
        };
        let (ok, out) = run(script(&p, 10, &test_id()), b"half");
        assert!(!ok && out.contains("4 of 10 bytes"), "{out}");
        assert_eq!(std::fs::read(&file).unwrap(), b"old");
        std::fs::remove_file(&file).ok();
    }
}
