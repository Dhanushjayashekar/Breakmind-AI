# 2.0 open-source preview

Adds Apache-2.0 licensing, contributor and security policies, GitHub issue and pull-request templates, and expanded local-secret/data ignore rules. No application runtime behavior changed from the 2.0 archive. Historical environment-specific QA output was sanitized for public distribution without changing its reported outcome.

Verification: 42 existing tests passed in the available environment before packaging; see qa/open-source-pytest.txt for the post-change run. No remote repository was created, no cloud deployment was performed, and no new independent security audit or dependency license/vulnerability audit was performed. Review third-party obligations and confirm ownership before publishing. Enable private vulnerability reporting and branch protection on GitHub.
