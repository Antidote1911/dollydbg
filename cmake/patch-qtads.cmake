# ADS (Qt Advanced Docking System) fix applied after the download (PATCH_COMMAND).
#
# Under X11, ADS creates the floating window of a detached panel as a child of the dock
# manager then calls winId() on it. With Qt 6.12, this makes the manager and its
# areas native; when a page's layout is then restored, these native windows are left
# orphaned: pieces of other pages drawn on top, frozen page, and the warning
# "QWidgetWindow(…) must be a top level window" at each context menu.
# ADS already creates these windows without a parent under Wayland: we do the same everywhere (the manager
# deletes them itself and keeps them on top under X11).
set(file "${CMAKE_CURRENT_SOURCE_DIR}/src/FloatingDockContainer.cpp")
file(READ "${file}" text)
set(before "tFloatingWidgetBase(internal::isWayland() ? nullptr : static_cast<QWidget*>(DockManager)),")
set(after "tFloatingWidgetBase(nullptr), // Hydra64 : sans parent partout (cmake/patch-qtads.cmake)")
string(FIND "${text}" "${after}" done)
if(done EQUAL -1)
    string(FIND "${text}" "${before}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "patch-qtads : ligne attendue introuvable dans ${file} (version d'ADS changée ?)")
    endif()
    string(REPLACE "${before}" "${after}" text "${text}")
    file(WRITE "${file}" "${text}")
    message(STATUS "patch-qtads : fenêtres flottantes sans parent")
endif()

# Second fix: panel pinned to a side bar ("auto hide") without focus highlighting.
#
# CAutoHideSideBar::insertDockWidget() calls dockFocusController() without checking that it exists, but
# it is only created when the FocusHighlighting option is on, which is not our case. The call through a
# null pointer goes unnoticed in an optimised build and crashes under AddressSanitizer.
set(file "${CMAKE_CURRENT_SOURCE_DIR}/src/AutoHideSideBar.cpp")
file(READ "${file}" text)
set(before "DockWidget->dockManager()->dockFocusController()->clearDockWidgetFocus(DockWidget);")
set(after "if (auto* Focus = DockWidget->dockManager()->dockFocusController()) Focus->clearDockWidgetFocus(DockWidget); // cmake/patch-qtads.cmake")
string(FIND "${text}" "${after}" done)
if(done EQUAL -1)
    string(FIND "${text}" "${before}" found)
    if(found EQUAL -1)
        message(FATAL_ERROR "patch-qtads : ligne attendue introuvable dans ${file} (version d'ADS changée ?)")
    endif()
    string(REPLACE "${before}" "${after}" text "${text}")
    file(WRITE "${file}" "${text}")
    message(STATUS "patch-qtads : contrôleur de focus absent toléré")
endif()
