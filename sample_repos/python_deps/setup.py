from setuptools import setup

# Trap: package named in comment
# install_requires = ["cryptography"]

setup(
    name="sample-setup-pkg",
    version="1.0.0",
    install_requires=[
        "flask>=2.0.0",
        "pycryptodomex>=3.20.0",
        "rsa-tools>=1.0.0",
    ],
    extras_require={
        "dev": ["pytest>=8.0.0"],
    },
)
