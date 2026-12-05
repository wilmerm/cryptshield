from setuptools import setup, find_packages

setup(
    name="cryptshield",
    version="2.0.0",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    install_requires=[
        "cryptography",
        "Pillow",
    ],
    entry_points={
        "console_scripts": [
            "cryptshield=cryptshield.cryptshield:main",
        ]
    },
)
