# SDSP

The Secure Data Statistics Platform (SDSP) is a system for multiple
parties to perform collaborative data science studies using secure
multiparty computation (MPC) to keep each party's data private.

SDSP has two main parts:

- The SDSP Core components, in [`core/`](core/), which consist of the
  SDSP core library and command-line interface (CLI).
  These components handle the data logistics of running studies.
  At a high level, the study principal investigator (PI) can create a
  study, invite the other study participants, specify schemas for the
  input and output data, and specify how the data is secret-shared
  between the participants.
  The participants can then collectively perform the study from start to
  end, and the study actions and data are automatically checked for
  consistency throughout this process, reducing procedural errors.

- The MPC Engine, in [`mpc_backend/`](mpc_backend/), which performs a
  two-party computation (along with a third party that serves as a
  trusted correlation dealer) that computes a secure join and ordinary
  least squares (OLS) regression.

## Examples

The following examples walk through the process of running a study with
SDSP:

1. [CLI-only example](core/examples/basic/README.adoc): Runs a study
   using the CLI, with a placeholder MPC computation.
   See [`core/README.adoc`](core/README.adoc) for how to install the
   CLI.

2. [MPC-only example](mpc_backend/README.md): Runs a secure join and OLS
   regression on an example dataset.

3. [Combined example](core/examples/ols_regression/README.adoc):
   Combines the previous two examples to run the complete example study,
   including both the CLI and the MPC parts.

## Visualizations

- [SDSP Case Study Timeline](https://stealthsoftwareinc.github.io/sdsp/sdsp_workflow_interactive.html): An interactive diagram that shows how our case study demonstration was conducted, step by step: what each party does at every step, and which files or data it sends to whom.

- [SDSP Case Study Map](https://stealthsoftwareinc.github.io/sdsp/sdsp_workflow_map.html): An interactive map that shows the big picture of the system architecture and data flow: where each piece of data originates, where it travels, and how it is protected along the way. 

<table>
  <tr>
    <td align="center" width="50%">
      <a href="https://stealthsoftwareinc.github.io/sdsp/sdsp_workflow_interactive.html">
        <img src="https://stealthsoftwareinc.github.io/sdsp/sdsp_workflow_interactive_screenshot.png" alt="SDSP Case Study Timeline">
      </a><br>
      <sub>SDSP Case Study Timeline</sub>
    </td>
    <td align="center" width="50%">
      <a href="https://stealthsoftwareinc.github.io/sdsp/sdsp_workflow_map.html">
        <img src="https://stealthsoftwareinc.github.io/sdsp/sdsp_workflow_map_screenshot.png" alt="SDSP Case Study Map">
      </a><br>
      <sub>SDSP Case Study Map</sub>
    </td>
  </tr>
</table>

## License

SDSP is licensed under the Apache License, Version 2.0.
