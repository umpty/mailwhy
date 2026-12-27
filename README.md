<img src=".github/logo.svg" width="72" height="72" alt="">

# mailwhy

Reads one received message and shows why it was not trusted, with the DNS record that fixes it.

Not released yet.

## Install and update

Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/umpty/install/main/install.sh | sh -s -- mailwhy
```

Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/umpty/install/main/install.ps1))) -Name mailwhy
```

Run the same command again to update. With Homebrew: `brew install umpty/tap/mailwhy` and `brew upgrade`.

## Usage

```sh
mailwhy
```

## Development

```sh
make check
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
