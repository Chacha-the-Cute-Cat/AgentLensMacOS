add_executable(agentlens_tests
  test_main.cpp
  test_json.cpp
  test_time_ulid.cpp
  test_event.cpp
  test_lineage.cpp
  test_agent.cpp
  test_policy.cpp
  test_sequence.cpp
  test_pipeline.cpp
  test_rotating_file.cpp
  test_platform.cpp
)
target_link_libraries(agentlens_tests PRIVATE agentlens_core)
target_include_directories(agentlens_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(agentlens_tests PRIVATE
  AGENTLENS_TEST_SOURCE_DIR="${CMAKE_SOURCE_DIR}"
)
agentlens_configure_target(agentlens_tests)

add_test(NAME agentlens_unit_tests COMMAND agentlens_tests)
set_tests_properties(agentlens_unit_tests PROPERTIES
  TIMEOUT 120
  WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
)

find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
  add_test(
    NAME agentlens_cli_integration
    COMMAND "${Python3_EXECUTABLE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/integration/test_cli.py"
      "$<TARGET_FILE:agentlensd>"
      "$<TARGET_FILE:agentlensctl>"
      "${CMAKE_SOURCE_DIR}/config/rules.json"
  )
  set_tests_properties(agentlens_cli_integration PROPERTIES
    TIMEOUT 120
    WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
  )
endif()
