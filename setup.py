from setuptools import setup

setup(
    name="webscanpro",
    version="1.0.0",
    packages=["webscanpro"],
    install_requires=[
        "requests>=2.25.0",
        "beautifulsoup4>=4.9.0",
        "tqdm>=4.60.0", 
        "jinja2>=3.0.0",
    ],
)