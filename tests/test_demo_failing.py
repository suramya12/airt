"""Demonstration only. This test fails on purpose, to show that a failing test blocks a merge into main.
The pull request that carries it is closed without merging."""


def test_a_failing_test_blocks_the_merge():
    assert 1 + 1 == 3, "deliberate failure: branch protection must block this pull request"
