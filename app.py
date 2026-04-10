from flask import Flask, render_template, request
import re
import random
import string
import hashlib
import requests

app = Flask(__name__)

def check_password(password):
    score = 0
    feedback = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append("Password is too short")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add an uppercase letter")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add a lowercase letter")

    if re.search(r"[0-9]", password):
        score += 1
    else:
        feedback.append("Add a number")

    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        score += 1
    else:
        feedback.append("Add a special character")

    if score <= 2:
        strength = "Weak"
    elif score <= 4:
        strength = "Moderate"
    else:
        strength = "Strong"

    return strength, feedback


def estimate_crack_time(password):
    length = len(password)

    if length < 6:
        return "Instantly"
    elif length < 8:
        return "A few minutes"
    elif length < 10:
        return "A few hours"
    elif length < 12:
        return "Days to weeks"
    elif length < 14:
        return "Months"
    else:
        return "Years+"


def generate_password(length):
    characters = string.ascii_letters + string.digits + string.punctuation
    return ''.join(random.choice(characters) for _ in range(length))


def check_breach(password):
    sha1_password = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix = sha1_password[:5]
    suffix = sha1_password[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    response = requests.get(url)

    hashes = (line.split(":") for line in response.text.splitlines())

    for h, count in hashes:
        if h == suffix:
            return int(count)

    return 0


@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    generated = None

    if request.method == "POST":

        if "password" in request.form and request.form["password"]:
            password = request.form["password"]

            strength, feedback = check_password(password)
            crack_time = estimate_crack_time(password)
            breach_count = check_breach(password)

            result = {
                "strength": strength,
                "feedback": feedback,
                "crack_time": crack_time,
                "breach_count": breach_count
            }

        elif "length" in request.form and request.form["length"]:
            length = int(request.form["length"])
            generated = generate_password(length)

    return render_template("index.html", result=result, generated=generated)

if __name__ == "__main__":
    app.run(debug=True)