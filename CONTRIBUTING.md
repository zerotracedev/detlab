# Contributing

Scenarios are the heart of detlab. A good one turns a technique into commands that must be detected and commands that must not be, captured from a real run.

1. `detlab new your-technique --dir detlab/scenarios`
2. Fill it in following [docs/writing-scenarios.md](docs/writing-scenarios.md).
3. `detlab run your-technique` and commit the files under `fixtures/your-technique/` (traces and `prepare.log` are ignored).
4. `detlab rule your-technique` must report every positive detected and zero negatives matched.
5. `python -m unittest discover -s tests` must pass.

Code changes: keep the runtime dependency list to PyYAML, add a test next to the behaviour you change, and run the unit tests. Scenarios must stay safe to run on a workstation: no network traffic outside the lab, no changes outside the container.
