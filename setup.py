import setuptools

with open("README.md", "r") as fh:
    long_description = fh.read()

setuptools.setup(
    name="domain_stats", 
    version="1.1.0",
    author="MarkBaggett",
    maintainer="2Dman",
    author_email="lo127001@gmail.com",
    description="Malicious Domain Detection base on domain creation and first contact",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/2Dman/domain_stats",
    license = "GNU General Public License v3 (GPLv3",
    packages=setuptools.find_packages(),
    install_requires = [
        'diskcache>=5.6.3',
        'Flask>=3.1.3',
        'gunicorn>=26.0.0',
        'publicsuffixlist>=1.0.2',
        'python-dateutil>=2.9.0',
        'PyYAML>=6.0.3',
        'rdap>=1.7.0',
        'requests>=2.34.2'
        ],
    include_package_data = True,
    classifiers=[
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.14",
        "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
        "Operating System :: OS Independent",
    ],
    python_requires='>=3.14',
    entry_points = {
        'console_scripts': ['domain-stats=domain_stats.launch:main',
                            'domain-stats-settings=domain_stats.settings:main',
                            'domain-stats-utils=domain_stats.utils:main'],
    },
    package_data={'domain_stats': ['data/*.*']}
)
