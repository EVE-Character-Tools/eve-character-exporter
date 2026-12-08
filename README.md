# EVE Character Exporter

EVE Character Tools maintains this Windows exporter. It opens EVE sign-in for one pilot, reads gameplay data from Tranquility, and saves a ZIP that a launcher can import. It uses the authentication components from EVE Console v0.9.19, commit `2877648fc0eca886cafc2a1dc3d7932c0607b0d4`. The current build uses EVE Console's existing public client registration and callback.

Run `EveConsole.Export.exe export-character --output "C:\path\to\new-character.zip"` with an existing writable parent folder and the .NET 8 x64 runtime. The browser handles EVE sign-in. The helper keeps OAuth credentials in memory, reads the character's gameplay sections, and publishes the completed ZIP by renaming a temporary file. The exit codes are 0 for complete, 2 for incomplete, 3 for cancelled or timed out, and 1 for a failed export. Each ZIP contains a version 1 account.json manifest and per-section JSON. EVE grants access per character. The displayed group is a Tranquility source label.

Run the release script with the .NET 8 SDK on Windows.

```powershell
./release.ps1
```

The script writes `EveConsole.Export.exe`, `LICENSE`, and `retail-release.json` into `dist/v<version>`. The launcher uses the manifest's version-specific release URL and SHA-256 digest. The test executable in `tests` exercises the same command with a simulated browser and SSO/ESI responses.

## Attribution

EVE Console is distributed under GPLv3. See LICENSE. EsiAuthService.cs was adapted on 2026-12-08 from Auth/EsiAuthService.cs in the upstream project to bind the callback before opening the browser, validate the callback and add the export entry point. JwtHelper.cs and EsiTokenRevokedException.cs come from the same upstream release.

[EVE Console v0.9.19](https://github.com/kernoeve/EveConsole/releases/tag/v0.9.19)
