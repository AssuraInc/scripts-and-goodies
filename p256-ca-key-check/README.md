# P-256 Certificate Authority Key Check

Starting March 15, 2027, Google Chrome intends to stop trusting certificate authority (CA) keys that use the ECDSA P-256 curve. Websites whose certificate chain includes a P-256 CA key will show visitors a full-page warning unless they install a replacement certificate.

The trigger is the key belonging to a certificate authority in the chain, not your website's own key. These two scripts show you the key type of every certificate in the chain so you can tell whether you are affected.

Both scripts are read-only. They change nothing on any server.

| Script | Runs on | What it checks |
| --- | --- | --- |
| `ca-key-check.sh` | Linux, macOS, or Windows Subsystem for Linux, with OpenSSL | The chain any public HTTPS server actually sends, checked over the network |
| `ca-key-check.ps1` | PowerShell 7 on Windows, macOS, or Linux (Windows PowerShell 5.1 also works) | Any HTTPS server over the network, or with `-LocalBindings`, every HTTPS binding on a Windows server |

## ca-key-check.sh

```bash
chmod +x ca-key-check.sh
./ca-key-check.sh www.example.com        # port 443
./ca-key-check.sh www.example.com 8443   # another port
```

Requires OpenSSL and outbound access to the server's port. The script prints one block per certificate the server sends:

- `c1` is your website's own certificate. Its key type does not trigger the Chrome change.
- `c2` and any that follow belong to certificate authorities. If any of them shows `ASN1 OID: prime256v1` and `NIST CURVE: P-256`, you need a replacement certificate.

Sample output for an affected chain:

```text
== certificate c1
subject=CN=www.example.com
issuer=C=US, O=Example CA, CN=Example Issuing CA
            Public Key Algorithm: rsaEncryption
                Public-Key: (2048 bit)
== certificate c2
subject=C=US, O=Example CA, CN=Example Issuing CA
issuer=C=US, O=Example CA, CN=Example Root CA
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit field, 128 bit security level)
                ASN1 OID: prime256v1
                NIST CURVE: P-256
```

Older versions of OpenSSL word the `Public-Key` line differently, for example `(256 bit)`. The `ASN1 OID` and `NIST CURVE` lines are the ones to check.

Servers usually do not send the root certificate, so ask your certificate provider which key type its root uses.

## ca-key-check.ps1

> **Status:** not yet tested on a production server. Run it somewhere non-critical first and report any problems as a GitHub issue.

Runs in PowerShell 7 on Windows, macOS, or Linux. It also works in Windows PowerShell 5.1. It has two modes.

**Check any server over the network** (any operating system):

```powershell
./ca-key-check.ps1 www.example.com
./ca-key-check.ps1 www.example.com -Port 8443
```

This reports the chain your machine builds from the certificates the server sends. If the server's certificate does not validate on your machine, the script says so and still shows the chain it could build.

**Check a Windows server's own HTTPS bindings** (Windows only, run as administrator):

```powershell
.\ca-key-check.ps1 -LocalBindings
```

This reads every HTTPS binding from HTTP.sys, the part of Windows that IIS uses for HTTPS, and builds each certificate's chain from the server's own certificate stores. It catches internal-only sites that a network check from outside can't reach. No IIS PowerShell module is needed.

In both modes, any row flagged `P-256 CA key` needs a replacement certificate. Because the chain is built on the machine running the script, it can differ slightly from the exact chain a server sends. `ca-key-check.sh` shows exactly what the server sends.

### Installing PowerShell 7

- **Windows:** `winget install --id Microsoft.PowerShell --source winget`
- **macOS** (with Homebrew): `brew install --cask powershell`
- **Linux:** follow Microsoft's instructions for your distribution at [Install PowerShell](https://learn.microsoft.com/powershell/scripting/install/installing-powershell).

Then run the script with `pwsh ./ca-key-check.ps1 www.example.com`. On macOS and Linux, you can also run `chmod +x ca-key-check.ps1` once and then run `./ca-key-check.ps1` directly.

On Windows, if a downloaded script is blocked, read it first, then run `Unblock-File .\ca-key-check.ps1`.

## If a P-256 CA key turns up

Ask your certificate provider, hosting provider, or content delivery network for a replacement certificate issued by a certificate authority that does not use a P-256 key. Google's guidance prefers one that meets the NSA's CNSA 1.0 list, which means P-384 or 3,072-bit RSA. Install it before March 15, 2027.

## References

- Google Chrome Security Team, [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (December 3, 2026)
