FROM python:3.14-slim

#docker build -tag domain_stats_image http://github.com/markbaggett/domain_stats.git
#Configure the container choosing your hosts path and port
#docker run --name domain_stats_container -v /<a path on your host>:/host_mounted_dir -p 8000:<port on your host> domain_stats_image

# Pick up whatever Debian security patches exist at build time, rather than relying
# solely on however fresh the base image happened to be the day it was pulled.
# Rebuild periodically (e.g. monthly) to keep picking up new patches this way.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*

# Install the package and its dependencies
RUN mkdir /app
COPY . /app
RUN pip3 install --no-cache-dir /app
# python-whois is an optional dependency used by domain-stats-utils to patch RDAP failures
RUN pip3 install --no-cache-dir python-whois
# pip is a build-time tool only -- nothing in domain_stats invokes it at runtime.
# Removing it drops its bundled/vendored components (e.g. its vendored msgpack copy)
# from the final image instead of carrying them for no reason.
RUN pip3 uninstall -y pip && rm -rf /usr/local/lib/python3.14/ensurepip
RUN mkdir /host_mounted_dir

CMD ["domain-stats" ,"/host_mounted_dir"]
