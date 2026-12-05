# Sample input for the detector's own tests. Never imported or run.
import hashlib
import ssl
import subprocess

context = ssl._create_unverified_context()
digest = hashlib.md5(b"example").hexdigest()
password = "EXAMPLE-NOT-A-SECRET"
subprocess.run("echo example", shell=True)
