import pickle
import yaml
import marshal
from flask import request

# ruleid: unsafe-pickle-load
def load_session(fh):
    return pickle.load(fh)

# ruleid: unsafe-pickle-load
def deserialise(data):
    return pickle.loads(data)

# ruleid: unsafe-pickle-from-request
def load_from_request():
    data = request.data
    return pickle.loads(data)

# ruleid: unsafe-yaml-load
def parse_config(stream):
    return yaml.load(stream)

# ruleid: unsafe-yaml-load
def parse_config_full(stream):
    return yaml.load(stream, Loader=yaml.FullLoader)

# ruleid: unsafe-marshal-load
def load_bytecode(data):
    return marshal.loads(data)

# ok: unsafe-pickle-load (json is safe)
import json
def safe_deserialise(data):
    return json.loads(data)

# ok: unsafe-yaml-load
def safe_yaml(stream):
    return yaml.safe_load(stream)

# ok: unsafe-yaml-load
def safe_yaml_loader(stream):
    return yaml.load(stream, Loader=yaml.SafeLoader)
