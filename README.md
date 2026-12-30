# AWAC-Controller

Windows controller for model residency, GPU admission and training evidence. The controller runs [HLV workload policy](https://github.com/ShahmLabs/HomeLabVisualiser/blob/main/native/coordinator/HlvWorkloads.py) in the same process to keep one journal writer. Install the matching policy under `C:\Program Files\HomeLab\Maintenance\Coordinator` before switching launchers. The launcher verifies both modules against their pinned SHA-256 values.

[Network checks](controller/network) and [host startup](controller/host) are controller sources. [AWAC-Residency](https://github.com/ShahmLabs/AWAC-Residency) owns the shared activation, renewal, preflight and relay modules. Stage that package before assembling a host with renewal.py and gateway_control.py. The [deployed](deployed) directory preserves the Windows deployment separately from the development sources.

The [desktop client](https://github.com/ShahmLabs/AWAC-Desktop) and [Android dashboard](https://github.com/ShahmLabs/AWAC-Android) use this controller. Review the service paths and local configuration before running any activation or migration scripts.

Run `python -m unittest discover -s tests` from [controller](controller) to check network membership with fixture data. [Integration patches](patches) are separate from the deployed copies.

The deployment snapshot is organized by subsystem. Use [Stage.ps1](deployed/AWAC/Controller/Stage.ps1) to reproduce its original sibling imports. The code-direct-27b-v1 folder preserves a separate, versioned runner implementation.
The startup helper reads AWAC_CONTROLLER_ROOT for installations outside the default HomeLab controller folder.
