FROM --platform=linux/amd64 ubuntu:latest

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    git \
    ragel \
    libboost-all-dev \
    libhyperscan-dev \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace

# Build image
# docker build -t hyperdpi_image .

# Run container (mount container with MAC)
# docker run -it --name hyperdpi_env -v "$(pwd)":/workspace hyperdpi_image bash

# Start container 
# docker start -ai hyperdpi_env

# Stop container
# docker stop hyperdpi_env