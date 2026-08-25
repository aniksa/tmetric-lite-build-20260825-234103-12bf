// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "TMetricLite",
    platforms: [.macOS(.v13)],
    products: [.executable(name: "TMetricLite", targets: ["TMetricLite"])],
    targets: [
        .executableTarget(
            name: "TMetricLite",
            path: "Sources/TMetricLite"
        )
    ]
)
