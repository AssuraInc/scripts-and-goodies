#!/usr/bin/env pwsh
<#
.SYNOPSIS
Lists the key type of every certificate in a TLS certificate chain and flags
P-256 keys that belong to certificate authorities.

.DESCRIPTION
Google Chrome intends to stop trusting certificate authority keys that use the
ECDSA P-256 curve on March 15, 2027. This script shows the key type of each
certificate in a chain so you can tell whether a site is affected.

Remote mode (Windows, macOS, or Linux): connects to a server, completes a TLS
handshake, and reports the chain this machine builds from the certificates the
server sends. Sends no application data.

Local mode (Windows only, run as administrator): reads this server's HTTPS
bindings from HTTP.sys, the Windows component IIS uses for HTTPS, and builds
each certificate's chain from the local certificate stores. No IIS PowerShell
module is needed.

Read-only. Changes nothing on any system.

.PARAMETER HostName
The server name to check, for example www.example.com.

.PARAMETER Port
The TLS port to connect to. Defaults to 443.

.PARAMETER LocalBindings
Check this Windows server's own HTTPS bindings instead of a remote host.

.EXAMPLE
./ca-key-check.ps1 www.example.com

.EXAMPLE
./ca-key-check.ps1 www.example.com -Port 8443

.EXAMPLE
.\ca-key-check.ps1 -LocalBindings

.NOTES
SPDX-License-Identifier: MIT
Copyright (c) 2026 Assura, Inc.
#>
[CmdletBinding(DefaultParameterSetName = 'Remote')]
param(
    [Parameter(Mandatory, Position = 0, ParameterSetName = 'Remote')]
    [ValidatePattern('^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$')]
    [string]$HostName,

    [Parameter(Position = 1, ParameterSetName = 'Remote')]
    [ValidateRange(1, 65535)]
    [int]$Port = 443,

    [Parameter(Mandatory, ParameterSetName = 'Local')]
    [switch]$LocalBindings
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

function ConvertTo-ChainReport {
    param(
        [string]$Target,
        [System.Security.Cryptography.X509Certificates.X509Certificate2[]]$Certs
    )
    for ($i = 0; $i -lt $Certs.Count; $i++) {
        $c = $Certs[$i]
        $position = 'Intermediate CA'
        if ($i -eq 0) { $position = 'Site' }
        elseif ($c.Subject -eq $c.Issuer) { $position = 'Root CA' }
        $key = Get-KeyType -Cert $c
        $flag = ''
        if ($i -gt 0 -and $key -eq 'EC P-256') { $flag = 'P-256 CA key: replace before March 15, 2027' }
        [pscustomobject]@{
            Target   = $Target
            Position = $position
            Subject  = $c.Subject
            Key      = $key
            Flag     = $flag
        }
    }
}

function Get-RemoteChain {
    param([string]$TargetHost, [int]$TargetPort)

    $script:CapturedChain = $null
    $script:PolicyErrors = $null

    # Certificate validation is NOT disabled. The callback records the chain
    # and the validation result, then returns the real result, so an untrusted
    # certificate still fails the handshake. The chain is reported either way.
    $callback = [System.Net.Security.RemoteCertificateValidationCallback] {
        param($sslSender, $certificate, $chain, $sslPolicyErrors)
        $script:PolicyErrors = $sslPolicyErrors
        if ($null -ne $chain) {
            $script:CapturedChain = @(foreach ($element in $chain.ChainElements) {
                    [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($element.Certificate)
                })
        }
        return ($sslPolicyErrors -eq [System.Net.Security.SslPolicyErrors]::None)
    }

    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        if (-not $client.ConnectAsync($TargetHost, $TargetPort).Wait(10000)) {
            throw "Timed out connecting to ${TargetHost}:$TargetPort."
        }
        $stream = [System.Net.Security.SslStream]::new($client.GetStream(), $false, $callback)
        try {
            $stream.ReadTimeout = 10000
            $stream.WriteTimeout = 10000
            try {
                $stream.AuthenticateAsClient($TargetHost)
            }
            catch [System.Security.Authentication.AuthenticationException] {
                if ($null -eq $script:CapturedChain) { throw }
                Write-Warning "The certificate did not validate on this machine ($($script:PolicyErrors)). The chain below is what this machine could build."
            }
        }
        finally {
            $stream.Dispose()
        }
    }
    finally {
        $client.Dispose()
    }
    return $script:CapturedChain
}

function Get-LocalBindingChains {
    if ($env:OS -ne 'Windows_NT') {
        throw '-LocalBindings works only on Windows.'
    }
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run -LocalBindings from an administrator PowerShell prompt.'
    }

    $base = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    foreach ($kind in 'SslBindingInfo', 'SslSniBindingInfo', 'SslCcsBindingInfo') {
        $path = Join-Path -Path $base -ChildPath $kind
        if (-not (Test-Path -LiteralPath $path)) { continue }
        foreach ($key in Get-ChildItem -LiteralPath $path) {
            $endpoint = $key.PSChildName
            $values = Get-ItemProperty -LiteralPath $key.PSPath
            $hashProp = $values.PSObject.Properties['SslCertHash']
            if ($kind -eq 'SslCcsBindingInfo' -or $null -eq $hashProp) {
                Write-Warning "${endpoint}: uses the Central Certificate Store or has no certificate hash. Check it manually."
                continue
            }
            $hash = ($hashProp.Value | ForEach-Object { $_.ToString('X2') }) -join ''
            $storeProp = $values.PSObject.Properties['SslCertStoreName']
            $store = 'My'
            if ($null -ne $storeProp -and $storeProp.Value) { $store = $storeProp.Value }
            $cert = Get-Item -LiteralPath "Cert:\LocalMachine\$store\$hash" -ErrorAction SilentlyContinue
            if ($null -eq $cert) {
                Write-Warning "${endpoint}: certificate $hash was not found in LocalMachine\$store."
                continue
            }
            $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
            try {
                $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                [void]$chain.Build($cert)
                $certs = @(foreach ($element in $chain.ChainElements) { $element.Certificate })
                ConvertTo-ChainReport -Target $endpoint -Certs $certs
            }
            finally {
                $chain.Dispose()
            }
        }
    }
}

if ($PSCmdlet.ParameterSetName -eq 'Local') {
    $results = @(Get-LocalBindingChains)
}
else {
    $certs = @(Get-RemoteChain -TargetHost $HostName -TargetPort $Port)
    if ($certs.Count -eq 0) { throw "No certificate chain was received from ${HostName}:$Port." }
    $results = @(ConvertTo-ChainReport -Target "${HostName}:$Port" -Certs $certs)
}

$results | Format-Table -AutoSize -Wrap
