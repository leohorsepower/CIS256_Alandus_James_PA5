# Alandus James
# CIS256 Fall 2026
# Programming Assignment 5

import bcrypt
from flask import Flask, render_template_string, request

app = Flask(__name__)


# Keep the form in this file so the assignment can be submitted as one file.
# Template variables preserve the name and username after an invalid entry.
# Password fields remain empty so passwords are not sent back in the page.
REGISTRATION_FORM = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Campus Connect Registration</title>
</head>
<body>
    <h1>Campus Connect</h1>
    <h2>Create Your Account</h2>

    {% if error %}
        <p role="alert" style="color: darkred;">{{ error }}</p>
    {% endif %}

    <form method="POST" action="/register">
        <label for="full_name">Full Name:</label><br>
        <input type="text" id="full_name" name="full_name"
               value="{{ full_name }}" required>
        <br><br>

        <label for="username">Username:</label><br>
        <input type="text" id="username" name="username"
               value="{{ username }}" required>
        <p>Use only letters, numbers, and underscores.</p>

        <label for="password">Password:</label><br>
        <input type="password" id="password" name="password" required>
        <p>Use at least 8 characters, including letters and numbers.</p>

        <label for="confirm_password">Confirm Password:</label><br>
        <input type="password" id="confirm_password"
               name="confirm_password" required>
        <br><br>

        <button type="submit">Register</button>
    </form>
</body>
</html>
"""


# Display the submitted information only after it passes validation.
# Jinja inserts these values as text rather than treating them as HTML.
CONFIRMATION_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Registration Complete</title>
</head>
<body>
    <h1>Registration Successful!</h1>
    <p>Welcome to Campus Connect, {{ full_name }}!</p>

    <p><strong>Full Name:</strong> {{ full_name }}</p>
    <p><strong>Username:</strong> {{ username }}</p>

    <p><strong>Hashed Password:</strong></p>
    <p style="overflow-wrap: anywhere;">{{ hashed_password }}</p>

    <a href="/register">Return to registration</a>
</body>
</html>
"""


# =========================
# DISPLAY REGISTRATION FORM
# =========================
@app.route("/register", methods=["GET"])
def show_registration():
    # Visiting the address in a browser sends a GET request.
    # Begin with empty fields and no validation message.
    return render_template_string(
        REGISTRATION_FORM,
        full_name="",
        username="",
        error=""
    )


# =========================
# PROCESS REGISTRATION
# =========================
@app.route("/register", methods=["POST"])
def process_registration():
    # Retrieve the fields submitted by the registration form.
    # Missing fields receive empty strings instead of causing an error.
    full_name = request.form.get("full_name", "").strip()
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    # Keep passwords exactly as entered, including any spaces.
    error = ""

    # Removing underscores lets isalnum check the remaining characters.
    # isascii limits usernames to standard English letters and digits.
    valid_username = (
        bool(username)
        and username.isascii()
        and username.replace("_", "").isalnum()
    )

    # An all-underscore username also satisfies the allowed-character rule.
    if username and all(character == "_" for character in username):
        valid_username = True

    # Examine each character to check for both letters and numbers.
    has_letter = any(character.isalpha() for character in password)
    has_number = any(character.isdigit() for character in password)

    # Check the entries on the server, even though the HTML uses required.
    if not full_name:
        error = "Please enter your full name."
    elif not valid_username:
        error = (
            "Username must contain only letters, numbers, and underscores."
        )
    elif len(password) < 8:
        error = "Password must contain at least 8 characters."
    elif not has_letter or not has_number:
        error = "Password must include both letters and numbers."
    elif password != confirm_password:
        error = "Passwords do not match. Please enter them again."
    elif len(password.encode("utf-8")) > 72:
        error = "Password is too long. Please use 72 UTF-8 bytes or fewer."

    # Redisplay the form with an explanation when validation fails.
    if error:
        return render_template_string(
            REGISTRATION_FORM,
            full_name=full_name,
            username=username,
            error=error
        ), 400

    # bcrypt works with bytes, so encode the password before hashing it.
    # A fresh salt makes repeated passwords produce different hashes.
    hashed_password = bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    )

    # Convert the hash back to text so it can be displayed on the page.
    return render_template_string(
        CONFIRMATION_PAGE,
        full_name=full_name,
        username=username,
        hashed_password=hashed_password.decode("utf-8")
    )


# =========================
# START THE APPLICATION
# =========================
if __name__ == "__main__":
    # Run locally on the port used in the assignment.
    app.run(port=5001)