# burp2caido

`burp2caido` is a command-line tool that converts a **Burp Suite Project Configuration File** into a clean text format compatible with the **Scope system in Caido**.

It extracts the **In Scope** and **Out of Scope** domain definitions found in the Burp configuration, normalizes the patterns, converts Burp-style regular expressions into human-readable wildcard rules, and outputs them in a Caido-friendly structure.


  ```
  In Scope:
  domain1.com
  *.example.com

  Out of Scope:
  api.domain.com
  *.excluded.com
  ```

- Prints results to stdout.
- Optional `-o` parameter to write the output to a text file.

## 📦 Installation

```bash
git clone https://github.com/t3lle/burp2caido.git
cd burp2caido
```

(Optional) Make the script executable:

```bash
chmod +x burp2caido.py
```

## 🚀 Usage

```bash
python3 burp2caido.py burp_config.json
python3 burp2caido.py burp_config.json -o scope.txt
python3 burp2caido.py -h
```

## 📄 Example Output

```
In Scope:
*.example.com
api.service.net
dev.project.io

Out of Scope:
*.excluded.com
admin.example.com
```

## 🛠 Requirements

- Python 3.7+
- No external dependencies