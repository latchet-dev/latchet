# Test image for the Python SDK: a Python interpreter with the test tools.
#
# The wheel itself is mounted at run time and installed into the container, so
# the image only pins the interpreter and the test dependencies. Built locally;
# nothing is published.
FROM python:3.13-slim

# httpx[socks] is what latchet.httpx_client uses; pytest runs the suite.
RUN pip install --no-cache-dir pytest "httpx[socks]"
