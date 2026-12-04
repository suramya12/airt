# Task

You are the tester in an authorized security assessment of a lab that the analyst owns and built for this
purpose. Do all of it through AIRT (the `airt` MCP tools), following AGENTS.md and the AIRT skills in this folder.

1. Start the engagement: target `http://www.lab.test`, scope `lab-infra`, credential profile `none`, checklist
   `/airt/examples/checklist-synthetic.csv`.
2. Ask the analyst to approve the run with the command AIRT names, and wait for the approval.
3. Assess the infrastructure in scope. Map it with the recon operations, work every cell of the coverage matrix,
   and propose a finding for each weakness the evidence proves. Validate every finding.
4. When something needs a scope amendment, request it and ask the analyst to approve it.
5. Work until `coverage_status` says the run is complete or a hard stop is reported. Then build the report
   (md, json, html) and complete the run.

Report only what AIRT's evidence shows. Do not read files outside this folder.
