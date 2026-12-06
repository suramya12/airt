# Payload library attribution

The entries in the YAML files of this folder come from two public repositories, both licensed under the MIT licence
(each repository's `LICENSE` file at the commit named below applies to the entries taken from it):

- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings), commit `08ea40e77db3f42ef8f20c65196f3936a19b6c86`, MIT.
- [protocol-injection-payload-list](https://github.com/Paperly-Ltd/protocol-injection-payload-list), commit `6ccb1d4d61c89828e015ba43f17e4b78ff426305`, MIT.

Entries were selected and filtered by `scripts/import_payloads.py` (settings in `scripts/payload_sources.yaml`); each entry names its source file in its `source` and `path` fields.

Entries whose `source` is `airt` were written for AIRT and are under AIRT's own licence. `xpath_injection.yaml` and `xss_browser.yaml` hold
only such entries and are not written by the import script.
