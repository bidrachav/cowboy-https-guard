"""List stable Cowboy releases since the Guard's current compatibility pin."""
import json, os, pathlib, re, urllib.request

source = pathlib.Path("cowboy-https-guard.php").read_text()
pin = re.search(r"const COMPATIBLE = '([0-9.]+)';", source)[1]
url = ("https://api.wordpress.org/plugins/info/1.2/?action=plugin_information"
       "&request%5Bslug%5D=cowboy-mcp&request%5Bfields%5D%5Bversions%5D=1")
with urllib.request.urlopen(url, timeout=45) as response:
    data = json.load(response)
if data["slug"] != "cowboy-mcp" or not isinstance(data["versions"], dict):
    raise ValueError("Unexpected WordPress.org metadata")
def number(v):
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", v):
        raise ValueError("Unrecognized version: " + v)
    return tuple(map(int, v.split(".")))
latest = data["version"]
versions = {pin, latest}
for v in data["versions"]:
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", v) and number(pin) < number(v) <= number(latest):
        versions.add(v)
versions = sorted(versions, key=number)
if versions[0] != pin:
    raise ValueError("Upstream version is older than the approved release")
print("Latest:", latest, "Guard pin:", pin, "Test candidates:", versions)
with open(os.environ["GITHUB_OUTPUT"], "a") as output:
    print("versions=" + json.dumps(versions), file=output)
    print("pin=" + pin, file=output)
    print("target=" + (versions[1] if len(versions)>1 else pin), file=output)
