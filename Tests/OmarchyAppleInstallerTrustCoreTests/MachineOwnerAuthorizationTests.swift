#if os(macOS)
  import Foundation
  import XCTest

  @testable import OmarchyAppleInstallerTrustCore

  final class MachineOwnerAuthorizationTests: XCTestCase {
    func testValidLocalAccountAndPasswordAreAccepted() throws {
      XCTAssertNoThrow(
        try MachineOwnerAuthorization(
          username: "mina",
          password: Data("owner-password".utf8)
        )
      )
    }

    func testShellMetacharactersAreRejectedFromUsername() {
      XCTAssertThrowsError(
        try MachineOwnerAuthorization(
          username: "mina;env",
          password: Data("owner-password".utf8)
        )
      ) {
        XCTAssertEqual(
          $0 as? MachineOwnerAuthorizationError,
          .invalidUsername
        )
      }
    }

    func testLineBreaksAreRejectedFromPassword() {
      XCTAssertThrowsError(
        try MachineOwnerAuthorization(
          username: "mina",
          password: Data("owner\npassword".utf8)
        )
      ) {
        XCTAssertEqual(
          $0 as? MachineOwnerAuthorizationError,
          .invalidPassword
        )
      }
    }

    func testOversizedPasswordIsRejected() {
      XCTAssertThrowsError(
        try MachineOwnerAuthorization(
          username: "mina",
          password: Data(repeating: 97, count: 1_025)
        )
      ) {
        XCTAssertEqual(
          $0 as? MachineOwnerAuthorizationError,
          .invalidPassword
        )
      }
    }

    func testNonUTF8PasswordIsRejected() {
      XCTAssertThrowsError(
        try MachineOwnerAuthorization(
          username: "mina",
          password: Data([0xff])
        )
      ) {
        XCTAssertEqual(
          $0 as? MachineOwnerAuthorizationError,
          .invalidPassword
        )
      }
    }

    func testDefaultCredentialResolveDelegatesToValidate() throws {
      struct ValidateOnlyValidator: MachineOwnerCredentialValidating {
        let accepts: Bool
        func validate(_ authorization: MachineOwnerAuthorization) throws {
          guard accepts else {
            throw MachineOwnerCredentialValidationError.rejected
          }
        }
      }

      let auth = try MachineOwnerAuthorization(
        username: "mina",
        password: Data("owner-password".utf8)
      )
      XCTAssertEqual(try ValidateOnlyValidator(accepts: true).resolve(auth), auth)
      XCTAssertThrowsError(try ValidateOnlyValidator(accepts: false).resolve(auth)) {
        XCTAssertEqual($0 as? MachineOwnerCredentialValidationError, .rejected)
      }
    }

    func testOpenDirectoryResolveRejectsUnknownAccount() throws {
      let auth = try MachineOwnerAuthorization(
        username: "omarchy-nonexistent-\(UUID().uuidString)",
        password: Data("wrong-password".utf8)
      )
      XCTAssertThrowsError(
        try OpenDirectoryMachineOwnerCredentialValidator().resolve(auth)
      ) {
        XCTAssertEqual($0 as? MachineOwnerCredentialValidationError, .rejected)
      }
    }
  }
#endif
