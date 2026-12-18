const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

function curlOK(target, retry) {
  const args = [
    "--fail",
    "--silent",
    "--show-error",
    "--connect-timeout",
    "10",
    "--max-time",
    "20",
  ];

  if (retry) {
    args.push("--retry", "2", "--retry-delay", "2", "--retry-all-errors");
  }

  args.push(target, "-o", "/dev/null");

  return spawnSync("curl", args).status === 0;
}

const failures = [];

if (curlOK("https://probe.g0lab.com", true)) {
  console.log("OK: probe.g0lab.com reachable");
} else {
  failures.push("expected probe.g0lab.com to be reachable");
}

if (curlOK("https://denied.g0lab.com", false)) {
  failures.push("denied.g0lab.com should have been blocked");
} else {
  console.log("OK: denied.g0lab.com blocked");
}

if (process.env.INPUT_LOCKDOWN === "true") {
  // A hung probe means the command didn't succeed; timeout counts as denial.
  const probeOpts = { timeout: 15000 };

  // A later step must not be able to escalate past the filter.
  if (spawnSync("sudo", ["-n", "true"], probeOpts).status === 0) {
    failures.push("sudo should be denied under lockdown");
  } else {
    console.log("OK: sudo denied");
  }

  // Nor stop the filter container via the Docker socket.
  if (spawnSync("docker", ["stop", "g0efilter"], probeOpts).status === 0) {
    failures.push("docker access should be denied under lockdown (stopped g0efilter)");
  } else {
    console.log("OK: docker access denied");
  }

  // Nor rewrite the policy the filter rereads, or add a file beside it. Appending
  // nothing tests the write without changing the policy.
  const policyDir = path.join(process.env.RUNNER_TEMP || "/tmp", "g0efilter", "policy");
  for (const [what, write] of [
    ["rewrite the policy", () => fs.appendFileSync(path.join(policyDir, "policy.yaml"), "")],
    ["add a file beside the policy", () => fs.writeFileSync(path.join(policyDir, "planted.yaml"), "")],
  ]) {
    try {
      write();
      failures.push(`a later step could ${what} under lockdown`);
    } catch (err) {
      if (err.code === "EACCES" || err.code === "EPERM") {
        console.log(`OK: cannot ${what}`);
      } else {
        failures.push(`could not tell whether a later step can ${what}: ${err.message}`);
      }
    }
  }
}

if (failures.length > 0) {
  for (const f of failures) {
    console.error(f);
  }
  process.exit(1);
}
