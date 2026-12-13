# Scanner input only. Never execute these synthetic examples.
import logging
import os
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

def log_environment_values():
    key = os.getenv("SERVICE_API_KEY")
    copied_key = key
    logging.debug("Key: %s", copied_key)
    logging.info(os.environ.get('SERVICE_ACCESS_TOKEN', ''))
    password = os.environ["DB_PASSWORD"]
    logging.warning(f"Password: {password}")
    logging.error("Password: %s", password)
    logging.exception("Password: %s", password)
    logging.critical("Password: %s", password)
