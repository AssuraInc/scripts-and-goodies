# P-256 Certificate Authority Key Check

Starting March 15, 2027, Google Chrome intends to stop trusting certificate authority (CA) keys that use the ECDSA P-256 curve. Websites whose certificate chain includes a P-256 CA key will show visitors a full-page warning unless they install a replacement certificate.

The trigger is the key belonging to a certificate authority in the chain, not your website's own key. These two scripts show you the key type of every certificate in the chain so you can tell whether you are affected.

Both scripts are read-only. They change nothing on any server.

| Script | Runs on | What it checks |
| --- | --- | --- |
| `ca-key-check.sh` | Linux, macOS, or Windows Subsystem for Linux, with OpenSSL | The chain any public HTTPS server actually sends, checked over the network |
| `ca-key-check.ps1` | A Windows server running IIS, in Windows PowerShell as an administrator | Every HTTPS binding on that server, with each chain built from the server's own certificate stores |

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

> **Status:** not yet tested on a production IIS server. Run it on a non-production server first and report any problems as a GitHub issue.

Run it on the IIS server in Windows PowerShell as an administrator:

```powershell
Unblock-File .\ca-key-check.ps1   # only if Windows blocks a downloaded script; read it first
.\ca-key-check.ps1
```

Requires the IIS `WebAdministration` PowerShell module, which is installed with the IIS management tools. The script lists each HTTPS binding, every certificate in its chain (site, intermediate CAs, and root CA), and the key type of each. Any row flagged `P-256 CA key` needs a replacement certificate.

Because it builds each chain from the server's own certificate stores, the result can differ from the chain a browser builds. Use `ca-key-check.sh` from another machine to see exactly what the server sends.

## If a P-256 CA key turns up

Ask your certificate provider, hosting provider, or content delivery network for a replacement certificate issued by a certificate authority that does not use a P-256 key. Google's guidance prefers one that meets the NSA's CNSA 1.0 list, which means P-384 or 3,072-bit RSA. Install it before March 15, 2027.

## References

- Google Chrome Security Team, [Keeping HTTPS connections safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (December 3, 2026)
