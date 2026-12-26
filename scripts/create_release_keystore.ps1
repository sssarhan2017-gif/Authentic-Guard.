$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# Compatible with Windows PowerShell 5.1 and PowerShell 7.
# Creates the permanent Android release key locally. Never commit these files.
$alias = "authentic-guard-release"
$keystore = Join-Path (Get-Location) "authentic-guard-release.jks"
$base64File = Join-Path (Get-Location) "authentic-guard-release.jks.base64"

if (-not (Get-Command keytool -ErrorAction SilentlyContinue)) {
    throw "Java keytool was not found. Install JDK 17 or newer and reopen PowerShell."
}
if ((Test-Path $keystore) -or (Test-Path $base64File)) {
    throw "Output already exists. Refusing to overwrite an existing signing identity."
}

$secure = Read-Host "Choose a strong keystore/key password (12+ characters)" -AsSecureString
$confirm = Read-Host "Repeat password" -AsSecureString
$b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
$b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($confirm)
$sha = $null
try {
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1)
    $again = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2)
    if ($plain.Length -lt 12) { throw "Password must be at least 12 characters." }
    if ($plain -cne $again) { throw "Passwords do not match." }

    $env:STORE_PASS = $plain
    & keytool -genkeypair -v -keystore $keystore -storetype JKS -alias $alias `
        -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -validity 10000 `
        -dname "CN=Authentic Guard Release, OU=Application Signing, O=Authentic Guard, C=YE" `
        -storepass:env STORE_PASS -keypass:env STORE_PASS
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $keystore)) {
        throw "keytool failed with exit code $LASTEXITCODE."
    }

    & keytool -list -keystore $keystore -alias $alias -storepass:env STORE_PASS
    if ($LASTEXITCODE -ne 0) {
        throw "The created keystore could not be verified."
    }

    $bytes = [IO.File]::ReadAllBytes($keystore)
    $b64 = [Convert]::ToBase64String($bytes)
    [IO.File]::WriteAllText($base64File, $b64, [Text.Encoding]::ASCII)
    $decoded = [Convert]::FromBase64String([IO.File]::ReadAllText($base64File))

    # Use APIs available in Windows PowerShell 5.1 (.NET Framework).
    $sha = [Security.Cryptography.SHA256]::Create()
    $hashOriginal = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace("-", "")
    $hashDecoded = [BitConverter]::ToString($sha.ComputeHash($decoded)).Replace("-", "")
    if ($hashOriginal -ne $hashDecoded) {
        Remove-Item $base64File -Force -ErrorAction SilentlyContinue
        throw "Base64 round-trip verification failed."
    }

    Write-Host ""
    Write-Host "SUCCESS: keystore created, alias verified, and Base64 round-trip passed."
    Write-Host "Keystore: $keystore"
    Write-Host "Base64:   $base64File"
    Write-Host "Alias:    $alias"
    Write-Host "SHA-256:  $hashOriginal"
    Write-Warning "Back up the JKS securely. Never upload either file to Git or send them in chat."
}
finally {
    Remove-Item Env:STORE_PASS -ErrorAction SilentlyContinue
    if ($sha) { $sha.Dispose() }
    if ($b1 -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1) }
    if ($b2 -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2) }
    $plain = $null
    $again = $null
}
