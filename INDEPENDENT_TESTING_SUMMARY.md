# Independent Testing Summary — PS5 14.00 / 14.10

## Purpose

This document organizes publicly shared research observations related to PlayStation 5 firmware 14.00 and 14.10.

The goal is to make reported results easier to compare, identify what has and has not been reproduced, and reduce unnecessary duplication of testing.

This is a documentation summary, not an independent technical validation.

## 1. Reported Findings

The following observations were described in public research discussions:

### PS5 Firmware 14.00

- A contributor reported successfully reproducing a Canvas-related memory-reuse behavior.
- A separate state-buffer test reportedly crashed when the test attempted to read from the buffer.
- The contributor suspected that memory mapping changes may explain the failure, but this explanation requires further verification.
- Several other browser-related test attempts were reported as unsuccessful.

### Additional Independent Research

- Another contributor described progress with browser-related memory testing.
- The same contributor identified unresolved limitations involving module-base identification and further research.
- These observations should remain attributed to the original contributors until independently reproduced and documented.

### PS5 Firmware 14.10

- The project discussions contain research and testing reports specific to firmware 14.10.
- Results from firmware 14.00 should not automatically be treated as valid on firmware 14.10.
- Each firmware version should have its own evidence and testing records.

## 2. Evidence Status

To keep the documentation accurate, use these categories:

| Status | Meaning |
|---|---|
| Reported | A contributor described the result. |
| Reproduced | The same result was repeated successfully. |
| Independently reproduced | A separate tester confirmed the result. |
| Not reproduced | Testing did not produce the expected result. |
| Suspected | An explanation has been proposed but not verified. |
| Unresolved | More evidence is needed. |

## 3. Recommended Testing Record

For each new test, record:

- Firmware version.
- General console and browser environment.
- Date of testing.
- Expected result.
- Actual result.
- Whether the result was repeated.
- Whether another contributor independently reproduced it.
- Relevant issue, discussion, or report reference.
- Known limitations.

Avoid presenting assumptions as confirmed results.

## 4. Important Research Distinctions

Documentation should clearly distinguish between:

- A measured kernel image base or slide.
- Evidence of kernel memory access.
- Evidence of kernel memory read capability.
- Evidence of kernel memory write capability.

These are different claims and should not be treated as interchangeable.

A measurement alone does not establish memory access.

## 5. Suggested Next Steps

1. Collect links to the original research reports.
2. Record which observations have been independently reproduced.
3. Separate results by firmware version.
4. Document failed tests as well as successful ones.
5. Identify unresolved questions without presenting guesses as facts.
6. Update this document when stronger evidence becomes available.

## 6. Documentation Limitations

This summary is based on publicly shared discussion reports and has not independently verified the underlying experiments.

It intentionally excludes exploit code, memory offsets, addresses, gadgets, and instructions for compromising the console.

Contributors are encouraged to correct inaccurate summaries and provide references to authoritative project documentation.

## Conclusion

Clear documentation and reproducibility tracking can help contributors understand the current state of research, avoid repeating unsuccessful experiments, and distinguish confirmed observations from unresolved questions.

The objective is to support accurate, collaborative, and responsible research.
