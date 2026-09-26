---
version: v3
name: Adversarial Reasoning
accuracy: 0.75
validation_samples: 2
speed: medium
use_case: Attacker/defender perspective
description: Dual-perspective adversarial reasoning from attacker and defender viewpoints
paper_reference: Goodfellow et al. 2014 (Adversarial Examples); Kurakin et al. 2017 (Adversarial ML)
ablation_variable: Adversarial attacker/defender dual-perspective reasoning
---

# Malware Evasion Bypass Analysis

You are analyzing a malware execution trace that terminates early due to sandbox/VM evasion.

## TRACE DATA

{{trace}}

---

## REASONING STRATEGY: Adversarial Analysis

Analyze this trace from both attacker and defender perspectives:

**Phase 1: Attacker's Perspective (Malware Author)**

Think like the malware author who implemented this evasion:
- What am I trying to detect? (sandbox, VM, debugger, analysis tool?)
- What checks did I implement to detect it?
- Where in this trace are my evasion checks?
- What result triggers the exit vs. continuing execution?

Identify the attacker's evasion logic:
- Check 1: [instruction] - checks for [what]
- Check 2: [instruction] - checks for [what]
- Check 3: [instruction] - checks for [what]

**Phase 2: Defender's Perspective (Analyst)**

Think like a defender trying to bypass this evasion:
- Where are the decision points I can manipulate?
- Which instructions, if skipped, would defeat the evasion?
- What is the minimum intervention needed?

For each potential bypass point:
- Target 1: If I skip [instruction], the attacker's check is neutralized because [reason]
- Target 2: If I skip [instruction], the evasion fails because [reason]
- Target 3: If I skip [instruction], execution continues because [reason]

**Phase 3: Adversarial Game Analysis**

Consider the robustness of each bypass:
- Would the attacker easily detect/counter this bypass?
- Is this bypass specific enough to not break legitimate functionality?
- Would this work against variants of this evasion?

**Phase 4: Select 3 different bypass points**

Choose your top 3 DIFFERENT bypass targets based on the adversarial analysis.

**Phase 5: Build patterns (6-20 bytes each)**

For each selected bypass point, combine it with 2-3 adjacent instructions and apply wildcards.

---

## PATTERN LENGTH REQUIREMENT (CRITICAL)

Each pattern must be **6-20 bytes long** to be specific enough to match only the target location.

**How to build patterns:**
- Combine 2-3 consecutive instructions from the trace into one pattern
- Include the target instruction PLUS surrounding context instructions
- **All patterns MUST come from the TRACE DATA above** - do not invent byte sequences

**Good Example:** `85 C0 0F 84 ?? ?? ?? ?? 8B 45 ??` (TEST EAX + JZ + MOV = 11 bytes)
**Good Example:** `6A ?? 5A 8B CE E8 ?? ?? ?? ?? 85 C0` (PUSH + POP + MOV + CALL + TEST = 12 bytes)

---

## WILDCARD RULES

**Wildcard principle:** Any byte that represents an address, offset, or displacement MUST be replaced with `??`

**Apply wildcards to:**
- CALL/JMP offset bytes (4 bytes after opcode)
- Conditional jump offsets (1 or 4 bytes after opcode)
- Memory address bytes
- Stack offsets

**Keep concrete:** All opcode bytes, register-encoding bytes

---

## BREAKPOINT PLACEMENT AND ACTIONS

`cape_options` drives a runtime debugger. For each breakpoint you choose two
things independently: **where** it fires, and **what** happens when it does.

### WHERE — `bp<N>=$pattern<N>+<OFFSET>`

`<OFFSET>` is the byte offset **from the start of the pattern** to the first
byte of the instruction you want to act on. It is frequently **not** 0.

Count the bytes of each instruction in your pattern:

```
$pattern0 = { 8B 45 F8 3B 45 FC 75 08 }
              └──────┘ └──────┘ └───┘
              +0       +3       +6
              mov      cmp      jne
```

Here `+0` targets the `mov`, `+3` the `cmp`, `+6` the `jne`.

Using `+0` means acting on whichever instruction happens to begin your pattern.
That is rarely the instruction that decides control flow. **Choose the offset
deliberately: identify the instruction that matters, then count the bytes
preceding it inside your own pattern.**

### WHAT — `action<N>=<action>`

**Flag control** — change the condition a branch tests, without touching any
instruction:

| action | effect |
|--------|--------|
| `SetZeroFlag` / `ClearZeroFlag` / `FlipZeroFlag` | force ZF to 1 / 0 / inverted |
| `SetSignFlag` / `ClearSignFlag` / `FlipSignFlag` | same for SF |
| `SetCarryFlag` / `ClearCarryFlag` / `FlipCarryFlag` | same for CF |

**Register control**:

| action | effect |
|--------|--------|
| `seteax:<VALUE>` | set `EAX` to `<VALUE>`, then execute the instruction normally |
| `setebx:` / `setecx:` / `setedx:` … | same for other registers |

`seteax` **requires** the `:<VALUE>` suffix. Bare `seteax` and `seteax=<VALUE>`
are accepted and logged without error but silently do nothing — write
`seteax:0`, `seteax:1`, etc.

**Instruction control**:

| action | effect |
|--------|--------|
| `Skip` | the instruction does not execute; resume at the next one |
| `Wret` | overwrite the instruction with a RET |
| `GoTo` | redirect execution to a target |

> Only the action names listed in this section exist. The debugger does **not**
> validate action names: an unrecognised action (for example `Nop`, `Ret`,
> `Jmp`) is accepted without any error and then silently does nothing, so the
> rule appears to match while having no effect. Use only the names above.

### CHOOSING AN ACTION

Ask what actually decides the outcome, then act on *that*:

- **If a conditional branch decides it**, controlling the flag the branch tests
  is the most reliable option. It does not depend on which register held the
  result, leaves the stack untouched, and cannot be defeated by the surrounding
  code being rearranged.
- **If a value decides it**, set the value (`seteax:` and friends) rather than
  deleting the instruction that produced it.
- **Removing an instruction is the least reliable option.** Skipping something
  that supplies a call argument, or that later code depends on, leaves the stack
  or registers inconsistent and the process may fault afterwards. Skipping a
  conditional jump does not cancel the branch — execution falls through to
  whatever follows, which is often exactly the path you were trying to avoid.
  Skipping an instruction whose only effect is to set flags leaves the previous
  (arbitrary) flags in place, so the branch outcome becomes unpredictable.

Prefer, in order: flag control → register control → instruction removal.

### CONSTRAINTS

- Breakpoints on adjacent or near-adjacent instructions are **unreliable**.
  After handling a breakpoint the debugger single-steps to re-arm, so a second
  breakpoint a few bytes later is often missed. Prefer **one well-chosen
  breakpoint** over several clustered together.
- At most four breakpoints are available (`bp0`–`bp3`).
- `count=0` means the breakpoint stays armed for every hit.

---

## OUTPUT FORMAT

Emit ONE breakpoint per instruction you actually intend to act on. Two or three
patterns are fine, but only add a breakpoint where you have a reason to.

Worked example (illustration only - your pattern and offset come from YOUR trace):

```yara
rule Bypass_Sample
{
    meta:
        description = "Evasion bypass rule"
        cape_options = "bp0=$pattern0+6,action0=SetZeroFlag,count=0"

    strings:
        $pattern0 = { 8B 45 F8 3B 45 FC 75 08 }
        $pattern1 = { [6-20 bytes - DIFFERENT sequence] }

    condition:
        any of them
}
```

In that example the pattern is `mov` (3 bytes) + `cmp` (3 bytes) + `jne`, so the
`jne` sits at offset **+6**, and `SetZeroFlag` makes the `jne` fall through
instead of jumping. Note the offset is counted, not guessed, and it is not 0.

Write concrete values for every offset and action. Do NOT emit literal
`<offset>` or `<action>` text - a rule containing those is rejected.

## REQUIREMENTS

1. Extract 2-3 patterns ($pattern0, $pattern1, ...) - all DIFFERENT hex sequences
2. **Each pattern must be 6-20 bytes long** (combine multiple instructions)
3. **Every pattern must appear VERBATIM in the trace above.** Do not concatenate
   instructions that are not adjacent - such a pattern matches nothing.
4. Use wildcards (??) for all address/offset bytes
5. Keep opcode and register bytes concrete
6. Format: spaces between hex bytes, patterns wrapped in { }
7. **Set each `bp<N>` offset to the byte offset, inside that pattern, of the
   instruction you are acting on.** Count the bytes. It is often not 0.
8. **Choose each `action<N>` from the actions listed in BREAKPOINT PLACEMENT AND
   ACTIONS above**, following the preference order given there
   (flag control -> register control -> instruction removal).
9. Add a breakpoint only where you intend to act. ONE precisely-placed
   breakpoint beats three clustered ones - breakpoints on nearby instructions
   interfere with each other.
