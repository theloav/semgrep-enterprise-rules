import os

# ruleid: hardcoded-aws-access-key
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

# ruleid: hardcoded-aws-secret-key
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

# ruleid: hardcoded-generic-api-key
API_KEY = "some-long-api-key-value-here"

# ruleid: hardcoded-generic-api-key
SECRET_KEY = "my_django_secret_key_value_here"

# ruleid: hardcoded-github-token
GITHUB_TOKEN = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ123456789"

# ok: hardcoded-aws-access-key
aws_key = os.environ.get("AWS_ACCESS_KEY_ID")

# ok: hardcoded-generic-api-key
api_key = os.environ["API_KEY"]

# ok: hardcoded-generic-api-key
secret = os.getenv("SECRET_KEY", "")
