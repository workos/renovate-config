import json
import os
from pathlib import Path
import subprocess
import textwrap
import unittest


SCRIPT = textwrap.dedent(
    Path(__file__).with_name("renovate-changelog-review.yml").read_text().split("        run: |\n", 1)[1]
)


class ChangelogReviewTest(unittest.TestCase):
    def review(self, author="renovate[bot]", *responses, current_head="commit", related_authors=()):
        mocks = r'''
gh() {
    if [[ "$*" == *"/statuses/"* ]]; then
        printf '%s\n' "$*" >&2
    elif [[ "$*" == *"/commits/"* ]]; then
        printf '%s\n' "$RELATED_AUTHORS"
    elif [[ "$*" == *"/pulls/"* ]]; then
        printf '%s\n' "$CURRENT_HEAD"
    fi
}
curl() {
    if [[ "$*" == *"-X POST"* ]]; then
        echo '{"session_id":"devin-test","url":"https://example.com/session"}'
    else
        IFS= read -r response <&3 || return 1
        printf '%s\n' "$response"
    fi
}
sleep() { :; }
exec 3<&0
'''
        env = {
            **os.environ,
            "RENOVATE_BOT_LOGINS": '["renovate[bot]", "workos-renovate-lockfile[bot]"]',
            "PR_AUTHOR": author,
            "PR_HEAD_SHA": "commit",
            "PR_BASE_SHA": "base",
            "PR": "1",
            "PR_URL": "https://example.com/pr/1",
            "REVIEW_CONTEXT": "",
            "GITHUB_REPOSITORY": "workos/test",
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_RUN_ID": "42",
            "DEVIN_API_TOKEN": "mock-token",
            "DEVIN_ORG_ID": "org-test",
            "CURRENT_HEAD": current_head,
            "RELATED_AUTHORS": json.dumps([[{"user": {"login": login}} for login in related_authors]]),
        }
        result = subprocess.run(
            ["bash", "-c", mocks + SCRIPT],
            env=env,
            input="".join(json.dumps(response) + "\n" for response in responses),
            text=True,
            capture_output=True,
            timeout=5,
        )
        states = [
            line.split("state=", 1)[1].split()[0]
            for line in result.stderr.splitlines()
            if "/statuses/commit" in line and "context=renovate/changelog-review" in line
        ]
        return result.returncode, states

    @staticmethod
    def finished(verdict="clear", head="commit"):
        return {
            "status": "running",
            "status_detail": "finished",
            "structured_output": {"head_sha": head, "verdict": verdict},
        }

    def test_both_bots_wait_for_finished_clear_review(self):
        for bot in ("renovate[bot]", "workos-renovate-lockfile[bot]"):
            with self.subTest(bot=bot):
                early = {**self.finished(), "status_detail": "working"}
                self.assertEqual(self.review(bot, early, self.finished()), (0, ["pending", "success"]))
                self.assertEqual(self.review(bot, early), (1, ["pending", "failure"]))

    def test_review_does_not_clear_a_blocker_or_incomplete_review(self):
        for response in (
            self.finished("blocked"),
            self.finished("incomplete"),
            self.finished(head="old-commit"),
            {"status": "running", "status_detail": "waiting_for_user"},
            {"status": "running", "status_detail": "finished"},
        ):
            with self.subTest(response=response):
                self.assertEqual(self.review("renovate[bot]", response), (1, ["pending", "failure"]))

    def test_changed_head_does_not_clear(self):
        self.assertEqual(
            self.review("renovate[bot]", self.finished(), current_head="new-commit"),
            (1, ["pending", "failure"]),
        )

    def test_ordinary_pull_request_needs_no_session(self):
        self.assertEqual(self.review("developer"), (0, ["pending", "success"]))
        self.assertEqual(
            self.review("developer", related_authors=["workos-renovate-lockfile[bot]"]),
            (1, ["pending", "failure"]),
        )


if __name__ == "__main__":
    unittest.main()
