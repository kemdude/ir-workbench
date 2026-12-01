# Incident Replay Workbench

Explore a recorded Windows case in a searchable, local event timeline. Each result opens the original event fields and identifies the source file and line.

## Run the demo

Use Python 3.10 or later and a modern browser. From this directory in PowerShell, run the command below. The workspace copy of the recording is under `data/`.

```powershell
python workbench.py .\data\psh_python_webserver.zip --open
```

The command creates `incident-timeline.html` in the current directory. You can also open that file directly. It contains the recording and runs offline without a local server or Python packages. To load an extracted JSON Lines log, pass that file path in place of the ZIP.

1. Select **Sysmon 1 · Process creation** in **Event type** and enter `python.exe` in **Process name**.
2. Open the single result. The detail pane points to source line **2075** on `WORKSTATION5` and shows `ParentImage` ending in `powershell.exe`. Look for `ProcessGuid` and `ParentProcessGuid` in the original fields.
3. Open the same timeline with `#event-2075` appended to its URL to return directly to the evidence, regardless of the active filters.

## Recording provenance

The demo uses OTRF Security Datasets’ Python HTTP Server case (`SDWIN-201029001615`), contributed by Roberto Rodriguez. For a fresh checkout, create `data/` and save `psh_python_webserver.zip` there. The archive contains `psh_python_webserver_2020-10-2900161507.json`, with one event per line. The source archive and generated timeline are ignored by Git. [OTRF case notebook](https://securitydatasets.com/notebooks/atomic/windows/execution/SDWIN-201029001615.html) · [Download the archive](https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/execution/host/psh_python_webserver.zip)

The downloaded ZIP had SHA-256 `58a62e35ee7a78e88cfca86e628e988a7192ec7fb24013b9d3b86766b25c8a17` and contained **2,395 events** across **20 event types**. The Python launch record names a PowerShell parent by image and GUID. The recording has no matching Sysmon process creation event for that parent on `WORKSTATION5`.

The timeline sorts by the recording’s `@timestamp`, with `TimeCreated` and `UtcTime` as fallbacks. The Python event’s exported `@timestamp` is `2020-10-29T12:16:10.372Z`, while its Sysmon `UtcTime` field reads `2020-10-29 04:16:10.367`. The timeline uses the same exported timestamp field across this recording and preserves both original values in event details.

## Where to look in the code

- [`workbench.py`](workbench.py) opens the archive, reads the JSON Lines log, sorts events by recorded UTC time, and embeds them in the standalone HTML. It assigns evidence links using the original line numbers before sorting.
- [`workbench.html`](workbench.html) filters by process basename and event type, renders the timeline, and resolves each `#event-<line>` link to the original fields.
