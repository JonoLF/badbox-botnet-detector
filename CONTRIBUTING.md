# Contribute to badbox-botnet-detector

Contributions are welcome. You can improve the documentation, report a problem, add tests or submit a code change.

## Fork the repository and create a branch

1. Fork [the repository](https://github.com/JonoLF/badbox-botnet-detector) on GitHub.
2. Replace `YOUR-USERNAME` with your GitHub username in the command below.
3. Clone your fork and create a branch for your change. Use the format `type/short-description`. Choose a prefix such as `feat/`, `fix/` or `docs/`. Use lowercase letters and separate words with hyphens.

```sh
git clone https://github.com/YOUR-USERNAME/badbox-botnet-detector.git
cd badbox-botnet-detector
git switch -c docs/improve-installation-guide
```

## Prepare the development environment

Follow the [installation instructions](README.md#installation). Skip the clone step because you already have a copy of your fork. Install the system version of ShellCheck, Bats and GNU Parallel. On Pop!_OS or Ubuntu, run this command.

```sh
sudo apt install shellcheck bats parallel
```

## Make your change

- Keep each pull request focused on one change.
- Read the [architecture guide](ARCHITECTURE.md) before you change the scan or quarantine procedure.
- For a code change, write the tests first. Cover incorrect inputs, internal errors and correct results.
- Use mocks and stubs in tests. Never let tests change the host network or contact a real box.
- Use British spelling and update the documentation if the behaviour changes.

## Check your change

Run these commands from the project directory. Check the exit status immediately after the tests. A value of `0` means the test command succeeded.

```sh
make check
timeout 900 make test
echo $?
```

If necessary, use `make fix` and `make format`. Review the changes and repeat the checks.

## Submit a pull request

1. Review your changes with `git diff` and `git status`. Exclude captures, scan results and the downloaded Synthient indicator file.
2. Commit each logical change separately. Use a Conventional Commit message such as `update: clarify the installation steps`.
3. Push your branch to your fork. Replace the example branch name with your branch name.

```sh
git push -u origin docs/improve-installation-guide
```

4. On GitHub, open a pull request from your branch to `main` in the original repository.
5. Explain the change, why it is necessary and which checks you ran. Link the related issue if there is one.
