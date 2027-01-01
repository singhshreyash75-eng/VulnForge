# VulnForge — Initial Offline Assessment Pilot

**Date:** January 1, 2027  
**Milestone:** 6.6C-8  
**Model:** Qwen2.5-Coder 7B  
**Provider:** Ollama  
**Evaluation:** Manual, exploratory, offline

## Experiment 1 — General ASVS Assessment

- Model produced an overconfident compliance conclusion.
- Missing evidence was not adequately acknowledged.
- Question ambiguity limits interpretation.

## Experiment 2 — ASVS V3.3.4

- Compliant scenario: correctly classified.
- Non-compliant scenario: correctly classified.
- Insufficient-evidence scenario: correctly classified.
- Classification result: 3/3.
- Minor error in interpretation of documentation requirements.

## Experiment 3 — Juliet Java 1.3

Sample: CWE674_Uncontrolled_Recursion__missing_base_01.java

- Main recursion defect correctly identified.
- Stack overflow risk correctly explained.
- Appropriate termination condition proposed.
- Incorrect concern reported regarding negative inputs in the corrected function.
- Proposed correction changes some original behavior.
- Provisional manual assessment: 7.5/10.

## Research limitations

- Small exploratory sample size.
- Manual evaluation.
- Dataset filenames, comments and method names reveal expected defects.
- Proposed code corrections were not compiled or executed.
- No runtime exploitability established.
- Results must not be generalized to overall model capability.

## Conclusion

The local model demonstrated useful defensive code-review and compliance-assessment capabilities, but also exhibited incorrect reasoning and overconfidence.

Further reproducible evaluation is required.