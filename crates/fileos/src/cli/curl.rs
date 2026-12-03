// SPDX-License-Identifier: AGPL-3.0-only

//! `fileos curl`: run curl with this node's token, against its gateway.

use std::path::Path;

use fileos_core::Error;

pub fn run(dir: &Path, mut args: Vec<String>) -> Result<(), Error> {
    let config = dir.join("gateway.curl");
    let addr = std::fs::read_to_string(dir.join("gateway.addr"))
        .ok()
        .filter(|_| config.exists())
        .ok_or_else(|| {
            Error::invalid(format!(
                "no node is running for {}: start it with `fileos node run`",
                dir.display()
            ))
        })?;
    let port = addr.trim().rsplit(':').next().unwrap_or_default();
    if let Some(last) = args.last_mut()
        && last.starts_with('/')
    {
        *last = format!("http://fileos.localhost:{port}{last}");
    }
    let status = std::process::Command::new("curl")
        .arg("--config")
        .arg(&config)
        .args(&args)
        .status()
        .map_err(|e| Error::invalid(format!("fileos curl needs curl: {e}")))?;
    std::process::exit(status.code().unwrap_or(1));
}
