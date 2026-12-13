# Scanner input only. Never execute these synthetic examples.
import ast
import logging
import os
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

def log_public_status(status_reporter):
    region = os.getenv("SERVICE_REGION")
    logging.info("Region: %s", region)
    rotation = os.getenv("SERVICE_API_KEY_ROTATION")
    logging.debug("Rotation interval: %s", rotation)
    key = os.getenv("SERVICE_API_KEY")
    logging.info("Configuration checked")
    logging.debug("Checked environment variable SERVICE_API_KEY")
    status_reporter.info(key)
    logging.info("Configuration checked", stack_info=key)
    if key is not None:
        logging.info("Credential present")
    key = "[redacted]"
    logging.debug("Key: %s", key)
