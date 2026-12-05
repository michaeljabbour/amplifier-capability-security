# Patterns the detector reports

These examples show what the rules look for. Do not copy them into real code.

```python
requests.get(url, verify=False)          # tls-verify-off
hashlib.sha1(data)                       # weak-digest
password = "EXAMPLE-NOT-A-SECRET"        # password-literal
subprocess.run(command, shell=True)      # shell-true
```
