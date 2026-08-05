# A Dockerfile is a recipe for building your app's container image, line by line.

FROM python:3.12-slim
# ↑ Start from an official slim Python image. "slim" = smaller = fewer packages = smaller attack surface.

RUN useradd --create-home --uid 10001 appuser
# ↑ Create a non-root user. Running as root inside a container is the #1 thing
#   scanners and Kubernetes policies reject. This is what makes the image "hardened."

WORKDIR /home/appuser/app
# ↑ Set the working directory for the commands that follow (like `cd`).

COPY app/requirements.txt .
# ↑ Copy ONLY requirements first (before the code) so Docker can cache the pip
#   install layer — it won't reinstall deps every time you change app code.

RUN pip install --no-cache-dir -r requirements.txt
# ↑ Install the dependencies. --no-cache-dir keeps the image smaller.

COPY app/ .
# ↑ Now copy the rest of the app code in.

USER 10001
# ↑ Drop from root to the unprivileged user for everything from here on (runtime).

EXPOSE 5000
# ↑ Document that the app listens on port 5000 (informational).

CMD ["python", "app.py"]
# ↑ The command that runs when the container starts.
