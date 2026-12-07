# Wrenchit Access Manager plugins

Plugins that let AI coding agents use the servers, Cloudflare and GitHub tokens and API secrets your Wrenchit account is permitted to use, through Wrenchit Access Manager (WAM). The agent names what to do; WAM applies the credential on its side and returns scrubbed output. No key, password or token ever reaches the agent.

## Claude Code

```bash
claude plugin marketplace add wrenchitorg/wrenchit-access-manager-plugins
```

```bash
claude plugin install wam@wrenchit
```

Restart Claude Code, then run `/wam:login` in any session to sign in with your Wrenchit account. Needs Node 18 or newer; there is nothing else to install.

To update later:

```bash
claude plugin marketplace update wrenchit
```

```bash
claude plugin update wam@wrenchit
```

What the tools do, how to be asked less often for the read-only ones, and the configuration variables are in [plugins/claude-code/README.md](plugins/claude-code/README.md).

## You need a Wrenchit account

The plugin is only a client. Servers and tokens are added in WrenchitCode (Settings > Access), and every call is checked against your account's policy by WAM.
