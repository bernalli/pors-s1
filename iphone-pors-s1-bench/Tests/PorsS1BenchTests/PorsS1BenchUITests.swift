// SPDX-License-Identifier: MIT
// Regression tests for PorsS1BenchUI idle-timer lifecycle guards.

#if canImport(SwiftUI)
import Dispatch
@testable import PorsS1BenchUI
import XCTest

@MainActor
final class PorsS1BenchUITests: XCTestCase {
    private enum SyntheticError: Error, Equatable {
        case failedRun
    }

    func testIdleTimerDisabledDuringSuccessfulBenchmarkAndRestored() async {
        var transitions: [Bool] = []
        let controller = PorsS1IdleTimerController { disabled in
            transitions.append(disabled)
        }
        let (startedStream, startedContinuation) = AsyncStream<Void>.makeStream()
        let release = DispatchSemaphore(value: 0)
        var completedValue: Int?

        let task = PorsS1BenchLifecycle.execute(idleTimer: controller) {
            startedContinuation.yield()
            startedContinuation.finish()
            release.wait()
            return 528
        } onComplete: { result in
            if case .success(let value) = result {
                completedValue = value
            }
        }

        var iterator = startedStream.makeAsyncIterator()
        _ = await iterator.next()
        XCTAssertTrue(controller.isHoldingAssertion, "idle timer must stay disabled while benchmark is running")
        XCTAssertEqual(transitions, [true])

        release.signal()
        await task.value

        XCTAssertEqual(completedValue, 528)
        XCTAssertFalse(controller.isHoldingAssertion, "idle timer must be restored after benchmark completion")
        XCTAssertEqual(transitions, [true, false])
    }

    func testIdleTimerRestoredOnBenchmarkError() async {
        var transitions: [Bool] = []
        let controller = PorsS1IdleTimerController { disabled in
            transitions.append(disabled)
        }
        var caughtError: Error?

        let task = PorsS1BenchLifecycle.execute(idleTimer: controller) { () throws -> Int in
            throw SyntheticError.failedRun
        } onComplete: { result in
            if case .failure(let error) = result {
                caughtError = error
            }
        }

        await task.value

        XCTAssertEqual(caughtError as? SyntheticError, .failedRun)
        XCTAssertFalse(controller.isHoldingAssertion, "idle timer must be restored on benchmark failure")
        XCTAssertEqual(transitions, [true, false])
    }

    func testIdleTimerRestoredOnDisappearWithoutClobberingWhenIdle() async {
        var transitions: [Bool] = []
        let controller = PorsS1IdleTimerController { disabled in
            transitions.append(disabled)
        }

        // Negative path: disappearing while no benchmark is running must not clobber host app state.
        controller.handleDisappear()
        XCTAssertFalse(controller.isHoldingAssertion)
        XCTAssertEqual(transitions, [])

        // Positive path: disappearing mid-benchmark restores the idle timer immediately without double-release on completion.
        let (startedStream, startedContinuation) = AsyncStream<Void>.makeStream()
        let release = DispatchSemaphore(value: 0)
        let task = PorsS1BenchLifecycle.execute(idleTimer: controller) {
            startedContinuation.yield()
            startedContinuation.finish()
            release.wait()
            return true
        } onComplete: { _ in }

        var iterator = startedStream.makeAsyncIterator()
        _ = await iterator.next()
        XCTAssertEqual(transitions, [true])

        controller.handleDisappear()
        XCTAssertFalse(controller.isHoldingAssertion)
        XCTAssertEqual(transitions, [true, false])

        release.signal()
        await task.value
        XCTAssertFalse(controller.isHoldingAssertion)
        XCTAssertEqual(transitions, [true, false])
    }
}
#endif
