// swift-tools-version: 6.1
// SPDX-License-Identifier: MIT

import PackageDescription

let package = Package(
    name: "PorsS1Bench",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "PorsS1BenchCore", targets: ["PorsS1BenchCore"]),
        .library(name: "PorsS1BenchUI", targets: ["PorsS1BenchUI"]),
        .executable(name: "pors-s1-bench", targets: ["pors-s1-bench"]),
    ],
    targets: [
        .target(
            name: "PorsS1BenchCore"
        ),
        .target(
            name: "PorsS1BenchUI",
            dependencies: ["PorsS1BenchCore"]
        ),
        .executableTarget(
            name: "pors-s1-bench",
            dependencies: ["PorsS1BenchCore"]
        ),
        .testTarget(
            name: "PorsS1BenchTests",
            dependencies: ["PorsS1BenchCore", "PorsS1BenchUI"]
        ),
    ]
)
