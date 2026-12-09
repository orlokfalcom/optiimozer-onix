## Run Optimizer on Windows Server 2008-2012-2016-2019-2022 ##
#### Some options might not work properly ####
- ```optimizer.exe /unsafe```

## How to restart in SAFE MODE / NORMAL easily ##

- ```optimizer.exe /restart=safemode```
- ```optimizer.exe /restart=normal```

## Display version info from command line using:

- ```optimizer.exe /version```

## You may disable specific tools for troubleshooting purposes ##
#### Available list: ####

* Hardware inspection utility (```indicium```)
* Common Apps downloader tool (```apps```)
* HOSTS Editor tool (```hosts```)
* UWP Apps Uninstaller (```uwp```)
* Startup items tool (```startup```)
* Cleaner utility (```cleaner```)
* Integrator tool (```integrator```)
* Pinger tool (```pinger```)

#### Examples ####

- ```optimizer.exe /disable=indicium,uwp```
- ```optimizer.exe /disable=indicium,uwp,hosts```

## Disable or Reset svchost process splitting mechanism ##
### Reduces the amount of svchost processes running, improving RAM usage ###
### To disable it, you need to provide your amount of RAM using this command (example for 8GB RAM): ###

```optimizer.exe /svchostsplit=8```

#### Reset the mechanism to its default configuration using: ####
```optimizer.exe /resetsvchostsplit```

## Reset Optimizer configuration might fix it when can't open ##
```optimizer.exe /repair```

## How to disable/enable HPET (High Precision Event Timer) in order to gain a boost when gaming [use at your own risk!] ##

- ```optimizer.exe /disablehpet```
- ```optimizer.exe /enablehpet```

## Failure Detection, Auto-Repair & Universal CLI ##
- Inspect detected platform & capabilities (JSON):
  - ```optimizer.exe --info``` / ```optimizer.exe /info```
  - ```optimizer.exe --capabilities``` / ```optimizer.exe /capabilities```
- Run a silent parallel diagnostic scan and export a JSON/Markdown report:
  - ```optimizer.exe /diagnose``` (or `--diagnose`)
  - ```optimizer.exe --diagnose=C:\path\to\report.json --fast --parallel=4```
- Scan and automatically fix all safe issues (with rollback checkpoints) silently:
  - ```optimizer.exe /autofix``` (or `--autofix`)
  - ```optimizer.exe --autofix=C:\path\to\report.json --dry-run```
- Apply a Schema v2 universal cross-OS automation template:
  - ```optimizer.exe --universal-config=templates\template-universal.json --dry-run```
  - ```optimizer.exe /apply=templates\template-universal.json --dry-run```
