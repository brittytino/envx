# Releasing

Publish a GitHub release with a new tag such as `v0.5.0` on `main`. The `ci` workflow then tests everything, attaches the downloads and checksums and pushes the Docker image. That takes about 5 minutes; the downloads and the AWS command work once it is green.

Each download and the Docker image get a signed build proof (`gh attestation verify`, see the README), and the image carries a list of what is in it.
