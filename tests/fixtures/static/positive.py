# Scanner input only. Never execute these synthetic examples.
import subprocess
import requests

eval(value)
subprocess.run(command, shell=True)
subprocess.Popen(command, shell=True)
subprocess.call(command, shell=True)
subprocess.check_call(command, shell=True)
subprocess.check_output(command, shell=True)
requests.get(url, verify=False)
requests.post(url, verify=False)
requests.put(url, verify=False)
requests.patch(url, verify=False)
requests.delete(url, verify=False)
requests.head(url, verify=False)
requests.options(url, verify=False)
requests.request("GET", url, verify=False)
