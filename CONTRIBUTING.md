# Contributing

Scenarios are the heart of detlab. A good one turns a technique into commands that must be detected and commands that must not be, captured from a real run.

1. `detlab new your-technique --dir detlab/scenarios`
2. Fill it in following [docs/writing-scenarios.md](docs/writing-scenarios.md).
3. `detlab --out detlab/fixtures run your-technique` and commit the files under `detlab/fixtures/your-technique/` (traces and `prepare.log` are ignored). These captures ship in the package.
4. `detlab rule your-technique` must report every positive detected and zero negatives matched.
5. `detlab check detlab/fixtures/your-technique/*.yml` must report no issues (SigmaHQ validators, needs Docker).
6. `python -m unittest discover -s tests` must pass; it replays every shipped capture against every scenario's detection.
7. Add a row to the scenario table in the README and, if the SigmaHQ numbers change, regenerate `docs/coverage-sigmahq.md` and `docs/demo.gif` (`python scripts/render_demo.py /path/to/sigma/rules/linux`).

Code changes: keep the runtime dependency list to PyYAML, add a test next to the behaviour you change, and run the unit tests. Scenarios must stay safe to run on a workstation: no network traffic outside the lab, no changes outside the container.
