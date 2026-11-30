# Scanner input only. Never execute these synthetic examples.
import ast
import subprocess
import requests

ast.literal_eval(value)
subprocess.run(arguments, shell=False)
subprocess.Popen(arguments)
subprocess.call(arguments, shell=False)
subprocess.check_call(arguments)
subprocess.check_output(arguments)
requests.get(url, verify=True)
requests.post(url)
requests.put(url, verify="private-ca.pem")
requests.patch(url, verify=True)
requests.delete(url)
requests.head(url)
requests.options(url)
requests.request("GET", url, verify=True)
