#Requires -RunAsAdministrator
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Assura, Inc.
#
# ca-key-check.ps1: lists the key type of every certificate in the chain
# for each HTTPS binding on this IIS server, and flags P-256 keys that
# belong to certificate authorities. Read-only; changes nothing.
#
# Run in Windows PowerShell as an administrator on the IIS server:
#   .\ca-key-check.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module WebAdministration

# DER encodings of the named-curve identifiers for P-256, P-384, and P-521.
$Curves = @{
    '06082A8648CE3D030107' = 'P-256'
    '06052B81040022'       = 'P-384'
    '06052B81040023'       = 'P-521'
}

function Get-KeyType {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)
    switch ($Cert.PublicKey.Oid.Value) {
        '1.2.840.113549.1.1.1' {
            $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert)
            return "RSA $($rsa.KeySize)-bit"
        }
        '1.2.840.10045.2.1' {
            $hex = ($Cert.PublicKey.EncodedParameters.RawData | ForEach-Object { $_.ToString('X2') }) -join ''
            if ($Curves.ContainsKey($hex)) { return "EC $($Curves[$hex])" }
            return 'EC (other curve)'
        }
        default { return $Cert.PublicKey.Oid.FriendlyName }
    }
}

$Results = foreach ($Binding in Get-WebBinding -Protocol https) {
    $Site = ($Binding.ItemXPath -split "'")[1]
    if (-not $Binding.certificateHash) {
        [pscustomobject]@{ Site = $Site; Binding = $Binding.bindingInformation; Position = '-'
            Subject = 'No certificate hash (Central Certificate Store?); check manually'; Key = '-'; Flag = '' }
        continue
    }
    $Store = if ($Binding.certificateStoreName) { $Binding.certificateStoreName } else { 'My' }
    $Cert = Get-Item -LiteralPath "Cert:\LocalMachine\$Store\$($Binding.certificateHash)" -ErrorAction SilentlyContinue
    if (-not $Cert) {
        [pscustomobject]@{ Site = $Site; Binding = $Binding.bindingInformation; Position = '-'
            Subject = "Certificate not found in LocalMachine\$Store"; Key = '-'; Flag = '' }
        continue
    }
    $Chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $Chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    [void]$Chain.Build($Cert)
    $Count = $Chain.ChainElements.Count
    for ($i = 0; $i -lt $Count; $i++) {
        $C = $Chain.ChainElements[$i].Certificate
        $Position = if ($i -eq 0) { 'Site' } elseif ($C.Subject -eq $C.Issuer) { 'Root CA' } else { 'Intermediate CA' }
        $Key = Get-KeyType -Cert $C
        [pscustomobject]@{
            Site     = $Site
            Binding  = $Binding.bindingInformation
            Position = $Position
            Subject  = $C.Subject
            Key      = $Key
            Flag     = if ($i -gt 0 -and $Key -eq 'EC P-256') { 'P-256 CA key: replace before March 15, 2027' } else { '' }
        }
    }
}
$Results | Format-Table -AutoSize -Wrap
