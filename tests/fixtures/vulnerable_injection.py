"""Test fixture: Vulnerable code with injection vulnerabilities."""

import os
import subprocess


def execute_user_command(user_input):
    """Vulnerable: Command injection via os.system."""
    os.system(f"echo {user_input}")


def execute_subprocess_shell(cmd):
    """Vulnerable: Command injection via subprocess with shell=True."""
    subprocess.run(cmd, shell=True)


def unsafe_eval(expression):
    """Vulnerable: Code injection via eval."""
    result = eval(expression)
    return result


def unsafe_exec(code):
    """Vulnerable: Code injection via exec."""
    exec(code)


def sql_injection_format(user_id):
    """Vulnerable: SQL injection via string formatting."""
    query = "SELECT * FROM users WHERE id = %s" % user_id
    # cursor.execute(query)
    return query


def sql_injection_fstring(username):
    """Vulnerable: SQL injection via f-string."""
    query = f"SELECT * FROM users WHERE username = '{username}'"
    # cursor.execute(query)
    return query


def sql_injection_concat(table_name):
    """Vulnerable: SQL injection via concatenation."""
    query = "SELECT * FROM " + table_name + " WHERE active = 1"
    # cursor.execute(query)
    return query


# Safe examples for comparison
def safe_subprocess(filename):
    """Safe: Using list arguments without shell."""
    subprocess.run(["cat", filename], shell=False)


def safe_sql_parameterized(user_id):
    """Safe: Using parameterized query."""
    query = "SELECT * FROM users WHERE id = ?"
    # cursor.execute(query, (user_id,))
    return query
