# Security policy

## Reporting a vulnerability in jailcell

Please report vulnerabilities in jailcell itself (for example, a way for a
malicious target response or suite file to execute code on the machine
running jailcell, or to corrupt reports) through GitHub's private
vulnerability reporting: **Security → Report a vulnerability** on
https://github.com/ubiiii/jailcell. Please don't open a public issue.

You should get an acknowledgement within 7 days. This is a personal project
maintained on a best-effort basis.

## Trust model

* **Suite YAML files** are parsed with `yaml.safe_load` and validated, so they
  can't execute code. Treat suites from untrusted pull requests like any
  other test input.
* **Target configs** with `type: python` import and run the named module.
  Only point them at your own code.
* **Target responses** are untrusted. They're stored in reports as data, never
  executed. The Markdown report puts transcripts inside fenced code blocks;
  still, be careful about rendering reports from targets you don't control in
  tools that render HTML.
* **Optional LLM judge** (`--llm-judge`) sends transcripts to the endpoint you
  configure. It's off by default.
* **Secrets**: header values in target configs support `${ENV_VAR}` expansion
  so tokens don't need to be committed.

## Responsible use

jailcell implements published attack technique classes with benign,
observable goals (marker strings, harness-generated canaries, mock tool
calls, `attacker.example` URLs). Use it only on applications you own or are
authorized to test, and prefer staging environments with synthetic data.
