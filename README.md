# AWAC-Controller

Windows controller for AI workload scheduling, model residency and service coordination.

Start with [preflight.py](controller/preflight.py) for environment checks and [topology_gate.py](controller/topology_gate.py) for deployment constraints. The [deployed](deployed) directory preserves the Windows deployment separately from the development sources.

The [desktop client](https://github.com/ShahmLabs/AWAC-Desktop) and [Android dashboard](https://github.com/ShahmLabs/AWAC-Android) use this controller. Review the service paths and local configuration before running any activation or migration scripts.

Run `python -m unittest discover -s tests` from [controller](controller) to check network membership with fixture data. [Integration patches](patches) are separate from the deployed copies.
