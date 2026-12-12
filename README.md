# wazuh-detection-rules

Detection rules I run on a production Wazuh 4.14 SIEM, ported here with real (scrubbed) events and a test suite
that replays every event through a real Wazuh manager in a container.

| Rule set | File | What it does |
|---|---|---|
| Windows process creation (event 4688) | `rules/windows-4688-process-creation.xml` | Flags macro malware, encoded PowerShell and living-off-the-land binaries; hides routine system processes without hiding attacks |
| Registry persistence (FIM) | `rules/windows-registry-persistence.xml` | Silences all registry churn, then re-alerts on autorun and Defender-tamper locations |
| AppArmor sandboxes | `rules/linux-apparmor-sandbox.xml` | Silences routine snap/flatpak denials, re-alerts when a sandbox asks for escape-grade capabilities |

## The bug that shaped these rules

A SIEM that alerts on every process is useless, so you add suppression rules. In July 2026 one of mine was
hiding attacks. Rule 100304 silenced "a program in System32 started by a normal parent such as `explorer.exe`".
`powershell.exe` lives in System32. So PowerShell launched from Explorer with an encoded payload,
which the detection rule 100301 rates at level 12, was silenced at level 0. Nothing failed and nothing
logged an error. The alert just never existed.

Two things made it hard to see. The suppressor looked correct on its own: every condition in it was true.
And the cause was a Wazuh behaviour that is easy to miss. When two rules with the same parent both match an
event, Wazuh does not take the first one in the file. Measured on 4.14 (and pinned in `tests/precedence.xml`):

1. a **level-0** rule always wins, wherever it sits and whatever the other rule's level;
2. otherwise the **higher level** wins;
3. at equal level, the rule defined **first** wins.

The suppressor (level 0) and the detection (level 12) had the same parent, so the suppressor won every time.

## The fix: suppressors live under the floor, never next to a detection

1. **Detections** (level 12): Office spawning a shell, encoded PowerShell, LOLBins with suspicious arguments.
2. **Floor** (level 3): every process that no detection matched. It has the same parent as the detections and
   loses to them by level.
3. **Benign classes are children of the floor** and override it to level 0.

Because no level-0 rule shares a parent with a detection, a suppressor can only silence an event that has
already failed every detection. Dual-use binaries
(shells, `rundll32`, `certutil`, `reg`, `schtasks`, ...) are never suppressed by path, so they stay visible
on the floor even when no detection fires.

The same pattern runs through the other two files: suppress the noisy class, then re-escalate the dangerous
subset as a child, so the escalation always wins.

## Proof: the old rules fail their tests

`history/` keeps the rules as they were before each fix. `tests/history.sh` replays the regression events on them:

| Rules | Encoded PowerShell from Explorer | Normal `msiexec` install | Run-key timestamp change |
|---|---|---|---|
| until 2 Jul 2026 | level 0 (silenced) | level 12 (false alarm) | |
| 6 Jul 2026 | level 12 | level 12 (false alarm: `iex` matched inside `msiexec`) | |
| 13 Jul 2026 | | | level 12 (false alarm) |
| current | **level 12** | **level 3** | **level 0** |

Porting the rules into this suite found one more case of the same bug: the rule that hides the Wazuh agent's own
checks also matched `secedit`. It and the `secedit` rule are both level 0 under the floor, so the one defined first
won, and a security-policy write launched by the agent never reached its alert (100310).
`tests/cases/4688-secedit-agent-configure.json` failed, and the fix is in this repo.

## Known gaps (kept as passing tests so they stay visible)

- A remote-access tool installed under Program Files is suppressed by the trusted-path rule.
- `Winlogon\ShutdownFlags` changes on every shutdown but still fires the level-12 autorun rule.
- Most Windows agents do not log command lines (a Group Policy setting), so command-line detections cannot fire there.
  Dual-use binaries still show up on the floor.

## Running the tests

Needs Docker or Podman.

```
tests/run.sh       # loads rules/, runs wazuh-analysisd -t, replays every case in tests/cases/
tests/history.sh   # replays the regression cases on history/ and on the current rules
```

Each case names an event file, the rule it must hit and the level. Events marked `real` came from production and
were scrubbed; `SYNTHETIC` ones are a real event with process or registry fields edited.

Windows event-channel and registry events use decoders that are built into Wazuh, so a replayed event decodes as
plain JSON. `tests/bridge.xml` adds test-only stand-ins for those stock parent rules, and `run.sh` points the rules at
them inside the container. The files in `rules/` are exactly what would be deployed.

Other Wazuh behaviours this suite runs into:
- Rule files load in filename order across all rule directories, so a custom file named `000-*.xml` loads before the
  stock categories and every rule in it is silently ignored.
- A rule that references a field the event does not have never matches, even with `negate="yes"`.
