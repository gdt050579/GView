target_sources(GViewCore PRIVATE ContainerViewer.hpp Config.cpp Instance.cpp ItemDetails.hpp ItemDetails.cpp ItemAreas.cpp Settings.cpp)

add_testing_sources(GViewCore tests_containerviewer.cpp)
