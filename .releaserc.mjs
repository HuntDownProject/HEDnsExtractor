export default {
    branches: [
      "main",
      { name: "develop", prerelease: "rc", channel: "beta" }
    ],
    plugins: [
      [
        "@semantic-release/commit-analyzer",
        {
          preset: "angular",
          releaseRules: [
            { type: "docs", scope: "README", release: "patch" },
            { type: "refactor", release: "patch" },
            { type: "chore", release: "patch" },
            { scope: "no-release", release: false }
          ]
        }
      ],
      [
        "@semantic-release/release-notes-generator",
        {
          preset: "conventionalCommits",
          presetConfig: {
            types: [
              { type: "feat", section: "Features" },
              { type: "fix", section: "Bug Fixes" },
              { type: "perf", section: "Performance Improvements" },
              { type: "revert", section: "Reverts" },
              { type: "docs", section: "Documentation", hidden: false },
              { type: "style", section: "Styles", hidden: false },
              { type: "chore", section: "Miscellaneous Chores", hidden: false },
              { type: "refactor", section: "Code Refactors", hidden: false },
              { type: "test", section: "Tests", hidden: false },
              { type: "build", section: "Build System", hidden: false },
              { type: "ci", section: "CI/CD", hidden: false },
              { type: "improvement", section: "Improvements", hidden: false }
            ]
          }
        }
      ],
      [
        "@semantic-release/exec",
        {
          // update banner.go with the released version and generate a VERSION file
          // runs the repo script and then writes VERSION for downstream pipelines
          prepareCmd: "bash ./update_version.sh ${nextRelease.version} && echo \"release_version=${nextRelease.version}\" > VERSION"
        }
      ],
      [
        "@semantic-release/github",
        {
          assets: []
        }
      ],
      [
        "@semantic-release/git",
        {
          assets: ["VERSION","package.json","utils/banner.go","CHANGELOG.md"],
          message:
            "chore(release): ${nextRelease.version} [skip ci]\n\n${nextRelease.notes}"
        }
      ]
    ]
  };
  