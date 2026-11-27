/*
================================================================
Complete DevSecOps Jenkins Pipeline  (dev-sec shared library edition)
================================================================
Security Stages Included                          [EXISTING] / [NEW]
 1. Git Checkout                                   [EXISTING]
 -  Load Configuration                             [NEW]
 2. SBOM Generation (Syft + Grype)                 [EXISTING]
 3. License Scan (ScanCode)                        [EXISTING]
 4. Secret Scan (TruffleHog)                       [EXISTING]
 -  Secret Scan (Gitleaks)                         [NEW]
 5. SAST (SonarQube)                               [EXISTING]
 6. IaC Scan (Trivy)                               [EXISTING]
 7. Build                                          [EXISTING]
 8. Container Image Scan (Trivy)                   [EXISTING]
 -  Push Image to Registry                         [NEW, needed for signing]
 9. Deploy Stage                                   [EXISTING]
10. DAST Scan (OWASP ZAP)                          [EXISTING]
11. Sign & Verify Container (Cosign)               [EXISTING]
12. Push All Results to DefectDojo                 [EXISTING]
13. Archive Security Reports                       [EXISTING]

What changed
- [EXISTING] Every original stage, tool and report name is kept. The commands now
  live in the 'dev-sec' shared library (vars/ and src/com/abluva/).
- [NEW] Values that were hard-coded (image name, repository URL, credential ids,
  SonarQube server, DefectDojo URL and engagement, DAST target) come from
  .pipeline/config.yml, the DEVSEC_OVERRIDES map below, or build parameters.
- [NEW] Optional stages have 'when' guards. A skipped stage is listed with its
  reason in the console and in pipeline-summary.txt.
- [NEW] Every stage logs START and SUCCESS / UNSTABLE / FAILED with its duration.

How to customize (in this order of preference)
 1. .pipeline/config.yml in the application repository (see the example file).
 2. DEVSEC_OVERRIDES below, for values needed before the repository is read.
 3. Build parameters, for one-off runs. Empty parameters change nothing.

No repository URL, credential or token is stored in this file.
================================================================
*/

// [NEW] Loads the shared library registered in Jenkins as 'dev-sec'.
// CUSTOMIZE: pin a released version, for example @Library('dev-sec@v1.0.0') _
@Library('dev-sec') _

// [NEW] CUSTOMIZE: values applied on top of .pipeline/config.yml.
// 'checkout' must be set here (not in config.yml) when the job is not a
// "Pipeline script from SCM" job, because it runs before the repository is available.
// Example:
//   checkout: [gitUrl: 'https://git.example.com/team/app.git', branch: 'main', credentialsId: 'git-read-only']
def DEVSEC_OVERRIDES = [:]

// [NEW] Filled in by the 'Load Configuration' stage: [config: Map, plan: Map, digestRef: String]
def DEVSEC = [:]

pipeline {

    // [EXISTING] CUSTOMIZE: use an agent label that has Docker, cosign and bash, e.g. agent { label 'docker' }
    agent any

    // [NEW] Build hygiene. CUSTOMIZE: adjust retention and the overall timeout.
    options {
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '30'))
        timeout(time: 120, unit: 'MINUTES')
    }

    // [NEW] Build parameters. Empty values and DEFAULT keep the value from .pipeline/config.yml.
    parameters {
        string(name: 'APP_NAME', defaultValue: '', description: 'Image repository name, e.g. team/service (appName)')
        string(name: 'DOCKER_REGISTRY', defaultValue: '', description: 'Registry host and path, e.g. registry.example.com/team (dockerRegistry). Empty: no push, no signing')
        string(name: 'IMAGE_TAG', defaultValue: '', description: 'Image tag (imageTag), default latest')
        string(name: 'DEFECTDOJO_URL', defaultValue: '', description: 'DefectDojo base URL, e.g. https://defectdojo.example.com (defectDojo.url)')
        string(name: 'ENGAGEMENT_ID', defaultValue: '', description: 'DefectDojo engagement id (defectDojo.engagementId)')
        choice(name: 'ENABLE_DAST', choices: ['DEFAULT', 'true', 'false'], description: 'Run the OWASP ZAP stage (dast.enabled)')
        string(name: 'DAST_TARGET_URL', defaultValue: '', description: 'URL scanned by OWASP ZAP (dast.targetUrl)')
        choice(name: 'RUN_MODE', choices: ['DEFAULT', 'FULL', 'SCAN_ONLY', 'QUICK', 'INTERNAL_TEST'],
               description: 'FULL: every stage. SCAN_ONLY: no push/deploy/DAST/sign. QUICK: build + tests only. INTERNAL_TEST: build + tests + deploy of the local image, never pushes (runMode)')
        // [NEW] Resume a failed build: stages that already passed in the previous build of this job,
        // for the same commit and configuration, are skipped (resume.enabled).
        choice(name: 'RESUME', choices: ['DEFAULT', 'true', 'false'],
               description: 'true: skip stages that succeeded in the previous failed build for the same commit and configuration (resume.enabled)')
    }

    // [CHANGED] The original 'environment' block set SCANNER_HOME = tool 'sonar-scanner' and a fixed
    // IMAGE_NAME. SCANNER_HOME is now resolved inside the SAST stage, so builds without SonarQube do
    // not fail on a missing tool. IMAGE_NAME is still exported (see 'Load Configuration').

    stages {

        // [EXISTING] Git Checkout. [NEW] Uses 'checkout scm' unless DEVSEC_OVERRIDES.checkout.gitUrl is set.
        stage('Git Checkout') {
            steps {
                script {
                    devSecStage('checkout') {
                        Map co = (DEVSEC_OVERRIDES.checkout ?: [:]) as Map
                        Map scmVars
                        String detail
                        if (co.gitUrl) {
                            Map gitArgs = [url: co.gitUrl, branch: co.branch ?: 'main']
                            if (co.credentialsId) {
                                gitArgs.credentialsId = co.credentialsId
                            }
                            scmVars = git(gitArgs) as Map
                            detail = "${co.gitUrl} (${gitArgs.branch})".toString()
                        } else {
                            scmVars = checkout(scm) as Map
                            detail = 'job SCM'
                        }
                        // [NEW] An explicit checkout does not export GIT_COMMIT / GIT_URL to env.
                        // Provenance, resume markers, DefectDojo and the GitHub notifier need them.
                        for (String key in ['GIT_COMMIT', 'GIT_URL', 'GIT_BRANCH']) {
                            if (!env.getProperty(key) && scmVars?.get(key)) {
                                env.setProperty(key, scmVars.get(key).toString())
                            }
                        }
                        return [status: 'SUCCESS', detail: "${detail} at ${env.GIT_COMMIT ?: 'unknown commit'}".toString()]
                    }
                }
            }
        }

        // [NEW] Resolves .pipeline/config.yml + DEVSEC_OVERRIDES + build parameters and prints the stage plan.
        stage('Load Configuration') {
            steps {
                script {
                    devSecStage('config') {
                        DEVSEC.putAll(loadDevSecConfig(overrides: DEVSEC_OVERRIDES, params: params))
                        env.IMAGE_NAME = DEVSEC.config.imageRef
                        return [status: 'SUCCESS', detail: "image ${DEVSEC.config.imageRef}, runMode ${DEVSEC.config.runMode}".toString()]
                    }
                }
            }
        }

        // [EXISTING] Syft CycloneDX SBOM + Grype vulnerability scan of that SBOM.
        // [FIXED] Grype read 'Acra-sbom.json', which this pipeline never created; it now reads sbom.report.
        stage('SBOM Generation') {
            when { expression { DEVSEC.plan.sbom.run } }
            steps {
                script {
                    devSecStage('sbom') { buildSecure(DEVSEC.config + [scans: ['sbom']]) }
                }
            }
        }

        // [EXISTING] ScanCode license and copyright scan.
        stage('License Scan') {
            when { expression { DEVSEC.plan.license.run } }
            steps {
                script {
                    devSecStage('license') { buildSecure(DEVSEC.config + [scans: ['license']]) }
                }
            }
        }

        // [EXISTING] TruffleHog filesystem secret scan.
        stage('Secret Scan') {
            when { expression { DEVSEC.plan.secrets.run } }
            steps {
                script {
                    devSecStage('secrets') { buildSecure(DEVSEC.config + [scans: ['secrets']]) }
                }
            }
        }

        // [NEW] Gitleaks secret scan (git history when .git exists, otherwise the directory).
        // CUSTOMIZE: gitleaks.failOnLeak: true fails the build on any finding.
        stage('Secret Scan (Gitleaks)') {
            when { expression { DEVSEC.plan.gitleaks.run } }
            steps {
                script {
                    devSecStage('gitleaks') { buildSecure(DEVSEC.config + [scans: ['gitleaks']]) }
                }
            }
        }

        // [EXISTING] SonarQube analysis. CUSTOMIZE: sast.serverName, sast.scannerTool, sast.extraArgs
        // (the default keeps the original -Dsonar.java.binaries=.), sast.waitForQualityGate.
        stage('SAST Scan') {
            when { expression { DEVSEC.plan.sast.run } }
            steps {
                script {
                    devSecStage('sast') { buildSecure(DEVSEC.config + [scans: ['sast']]) }
                }
            }
        }

        // [EXISTING] Trivy filesystem scan (misconfig, vuln, secret). [NEW] optional iac.failOnSeverity gate.
        stage('IaC Security Scan') {
            when { expression { DEVSEC.plan.iac.run } }
            steps {
                script {
                    devSecStage('iac') { buildSecure(DEVSEC.config + [scans: ['iac']]) }
                }
            }
        }

        // [EXISTING] docker build. CUSTOMIZE: build.dockerfile, build.context, build.buildArgs.
        stage('Build Container Image') {
            when { expression { DEVSEC.plan.build.run } }
            steps {
                script {
                    devSecStage('build') { buildSecure(DEVSEC.config + [scans: ['build']]) }
                }
            }
        }

        // [EXISTING] Trivy image scan. [NEW] optional imageScan.failOnSeverity gate.
        stage('Container Image Scan') {
            when { expression { DEVSEC.plan.imageScan.run } }
            steps {
                script {
                    devSecStage('imageScan') { buildSecure(DEVSEC.config + [scans: ['imageScan']]) }
                }
            }
        }

        // [NEW] Push to dockerRegistry; returns the digest that is signed later.
        // Off by default (push.enabled: false). CUSTOMIZE: push.enabled, push.registryCredentialId.
        stage('Push Image') {
            when { expression { DEVSEC.plan.push.run } }
            steps {
                script {
                    devSecStage('push') {
                        Map pushed = pushImage(DEVSEC.config)
                        DEVSEC.digestRef = pushed.digestRef
                        return pushed
                    }
                }
            }
        }

        // [EXISTING] Deploy placeholder. [NEW] CUSTOMIZE: deploy.script runs a script from the
        // application repository with IMAGE_NAME set to the built image.
        stage('Deploy') {
            when { expression { DEVSEC.plan.deploy.run } }
            steps {
                script {
                    devSecStage('deploy') {
                        echo "Deploy application stage"
                        if (DEVSEC.config.deploy.script) {
                            sh(label: 'Deploy script', script: "bash '${DEVSEC.config.deploy.script}'")
                            return [status: 'SUCCESS', detail: "ran ${DEVSEC.config.deploy.script}".toString()]
                        }
                        return [status: 'SUCCESS', detail: 'placeholder only; deploy.script is not set']
                    }
                }
            }
        }

        // [EXISTING] OWASP ZAP baseline. [NEW] guarded by dast.enabled / ENABLE_DAST and dast.targetUrl;
        // [FIXED] also writes zap-scan-report.xml, which is the file DefectDojo can import.
        stage('DAST Scan') {
            when { expression { DEVSEC.plan.dast.run } }
            steps {
                script {
                    devSecStage('dast') { dastScan(DEVSEC.config) }
                }
            }
        }

        // [EXISTING] Cosign sign + verify. [NEW] runs only after 'Push Image', signs the pushed digest.
        // CUSTOMIZE: sign.keyCredentialId / sign.publicKeyCredentialId (Secret file credentials),
        // sign.passwordCredentialId (default 'cosign-password', as before).
        stage('Sign & Verify Container') {
            when { expression { DEVSEC.plan.sign.run } }
            steps {
                script {
                    devSecStage('sign') { signAndVerify(DEVSEC.config + [imageDigestRef: DEVSEC.digestRef ?: '']) }
                }
            }
        }

        // [EXISTING] DefectDojo import. [NEW] URL, engagement and token credential are configurable,
        // HTTP errors are detected and retried, and a failed upload marks the build UNSTABLE.
        // CUSTOMIZE: defectDojo.url, defectDojo.engagementId, defectDojo.tokenCredentialId.
        stage('Push Results to DefectDojo') {
            when { expression { DEVSEC.plan.defectDojo.run } }
            steps {
                script {
                    devSecStage('defectDojo') { defectDojoImport(DEVSEC.config + [plan: DEVSEC.plan]) }
                }
            }
        }

        // [EXISTING] Archive reports (fingerprinted). CUSTOMIZE: archive.artifacts.
        stage('Archive Reports') {
            when { expression { DEVSEC.plan.archive.run } }
            steps {
                script {
                    devSecStage('archive') {
                        // [NEW] Reports of stages that did not run in this build (left in the workspace by an
                        // earlier build, or kept for resume) are excluded; the files themselves stay.
                        String stale = devSecStage.staleReports(DEVSEC.config)
                        archiveArtifacts artifacts: DEVSEC.config.archive.artifacts, excludes: stale, fingerprint: true
                        return [status: 'SUCCESS', detail: "${DEVSEC.config.archive.artifacts}${stale ? ' (excluding reports of stages that did not run: ' + stale + ')' : ''}".toString()]
                    }
                }
            }
        }
    }

    // [NEW] Stage summary on every build, and reports are kept even when an earlier stage failed.
    post {
        always {
            script {
                devSecStage.summary(DEVSEC.plan ?: [:])
            }
            archiveArtifacts artifacts: 'pipeline-summary.txt', allowEmptyArchive: true
        }
        // [NEW] One notification for the stage whose failure ended the build (retries are inside
        // a stage, so intermediate attempts never notify). notifier.target selects local | github | none.
        failure {
            script {
                notifyFailure(DEVSEC.config ?: null, devSecStage.finalFailure())
                archiveArtifacts artifacts: (DEVSEC.config?.notifier?.localLog ?: 'notifications.log'), allowEmptyArchive: true
            }
        }
        unsuccessful {
            script {
                String reports = DEVSEC.config?.archive?.artifacts ?: '*.json, *.html, *.xml'
                archiveArtifacts artifacts: reports, excludes: devSecStage.staleReports(DEVSEC.config ?: null), allowEmptyArchive: true
            }
        }
    }
}
