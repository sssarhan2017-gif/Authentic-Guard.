$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# Creates the permanent Android release key locally. Never commit these files.
$alias = "authentic-guard-release"
$keystore = "authentic-guard-release.jks"
$base64File = "authentic-guard-release.jks.base64"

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
    if ($LASTEXITCODE -ne 0) { throw "keytool failed with exit code $LASTEXITCODE." }

    $bytes = [IO.File]::ReadAllBytes((Join-Path (Get-Location) $keystore))
    [IO.File]::WriteAllText((Join-Path (Get-Location) $base64File), [Convert]::ToBase64String($bytes))
    Write-Host ""
    Write-Host "Created $keystore and $base64File"
    Write-Host "Alias: $alias"
    Write-Warning "Back up the JKS securely. Never upload either file to Git or send them in chat."
}
finally {
    Remove-Item Env:STORE_PASS -ErrorAction SilentlyContinue
    if ($b1 -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1) }
    if ($b2 -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2) }
    $plain = $null
    $again = $null
}
