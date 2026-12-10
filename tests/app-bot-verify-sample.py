# TEST FILE — fake example credentials only, created to verify the GitHub App bot.
# NOT real secrets. This PR will be closed without merging.
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"

def run_user_code(code: str):
    return eval(code)  # noqa: S307 - intentionally unsafe, for bot testing
